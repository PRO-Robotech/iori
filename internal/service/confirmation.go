// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/regproof"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const confirmationRuleVersion = 1

var sha256DigestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

var errRegistrationMismatch = errors.New("authoritative registration differs from the reservation")

// RegistrationQuery names exactly the resource and version to read from Kaname.
type RegistrationQuery struct {
	Object                string
	Address               store.Address
	Ancestors             []string
	SourceVersion         string
	ModelRevision         string
	ModelDigest           string
	TraceID               string
	ExpectedNativeCreator string
}

type RegistrationSnapshot struct {
	RegistrationQuery
	Outcome              RegistrationOutcome
	ObservedAt           time.Time
	NativeCreatorMatched bool
}

type RegistrationOutcome string

const (
	RegistrationConfirmed RegistrationOutcome = "CONFIRMED"
	RegistrationMismatch  RegistrationOutcome = "MISSING_OR_MISMATCH"
)

type RegistrationReader interface {
	CheckRegistration(context.Context, RegistrationQuery) (RegistrationSnapshot, error)
}

type ProjectEditorReader interface {
	CheckProjectEditor(ctx context.Context, provisioner access.Actor, creatorSubjectID, projectID string) (bool, error)
}

type EnvironmentReserverReader interface {
	CheckEnvironmentReserver(ctx context.Context, provisioner access.Actor, creatorSubjectID, applicationID string) (bool, error)
}

type ProvisionerProfile struct {
	SubjectID string
	ClientID  string
	Name      string
}

type ConfirmationConfig struct {
	NativeOnly      bool
	Registry        RegistrationReader
	Initiators      ProjectEditorReader
	Proofs          *regproof.Verifier
	Provisioners    []ProvisionerProfile
	CatalogRevision string
	ModelRevision   string
	ModelDigest     string
	Now             func() time.Time
}

type confirmationRepository interface {
	GetRegistration(context.Context, string, string) (store.Registration, error)
	FindConfirmationReceipt(context.Context, store.ConfirmationRequest) (*store.Receipt, error)
	ReadEnvironmentReservation(context.Context, store.Address) (store.EnvironmentReservation, error)
	ConfirmRegistration(context.Context, store.ConfirmationRequest, func(store.Registration, *store.Receipt) (store.ProofBinding, error)) (*store.Receipt, error)
}

type provisionerIdentity struct{ subjectID, clientID string }

type confirmation struct {
	config   ConfirmationConfig
	repo     confirmationRepository
	profiles map[provisionerIdentity]string
}

// WithConfirmation enables confirmation through the read-only registration
// authority. Signed confirmations also require installed provisioner profiles.
func (s *Service) WithConfirmation(config ConfirmationConfig) (*Service, error) {
	repo, ok := s.repo.(confirmationRepository)
	switch {
	case !ok || s.reservations == nil || config.Registry == nil ||
		!kanameIDPattern.MatchString(config.CatalogRevision) || !kanameIDPattern.MatchString(config.ModelRevision) ||
		!sha256DigestPattern.MatchString(config.ModelDigest):
		return nil, errors.New("registration confirmation requires a repository, pinned model and registration authority")
	case config.NativeOnly && (config.Proofs != nil || len(config.Provisioners) != 0):
		return nil, errors.New("native-only registration cannot configure signed proof verification")
	case !config.NativeOnly && (config.Initiators == nil || config.Proofs == nil || len(config.Provisioners) == 0):
		return nil, errors.New("signed registration confirmation requires a verifier, provisioners and an initiator authority")
	}
	profiles := make(map[provisionerIdentity]string, len(config.Provisioners))
	profileCounts := make(map[string]int, len(config.Provisioners))
	for _, profile := range config.Provisioners {
		identity := provisionerIdentity{profile.SubjectID, profile.ClientID}
		kind, id, ok := strings.Cut(identity.subjectID, ":")
		if !ok || (kind != "service_account" && kind != "user") || !kanameIDPattern.MatchString(id) ||
			!kanameIDPattern.MatchString(identity.clientID) || !kanameIDPattern.MatchString(profile.Name) || profiles[identity] != "" {
			return nil, errors.New("invalid registration provisioner profile")
		}
		profiles[identity] = profile.Name
		profileCounts[profile.Name]++
	}
	if config.Proofs != nil {
		for _, name := range config.Proofs.LiveProjectProfiles() {
			if profileCounts[name] != 1 {
				return nil, errors.New("live Project registration key requires one installed provisioner subject and client for its profile")
			}
		}
	}
	config.Provisioners = nil
	if config.Now == nil {
		config.Now = time.Now
	}
	enabled := *s
	enabled.confirmation = &confirmation{config: config, repo: repo, profiles: profiles}
	return &enabled, nil
}

func (s *Service) ConfirmationEnabled() bool { return s.confirmation != nil }

func (a *Applications) ConfirmRegistration(ctx context.Context, request *ioriv1.ConfirmApplicationRegistrationRequest) (*operation.Operation, error) {
	return a.service.confirmRegistration(ctx, store.ConfirmApplicationRPC, request.GetApplicationId(), request.GetInput())
}

func (s *Service) ConfirmRegistration(ctx context.Context, request *ioriv1.ConfirmEnvironmentRegistrationRequest) (*operation.Operation, error) {
	return s.confirmRegistration(ctx, store.ConfirmEnvironmentRPC, request.GetEnvironmentId(), request.GetInput())
}

func (s *Service) confirmRegistration(ctx context.Context, rpc, id string, input *ioriv1.ConfirmRegistrationInput) (*operation.Operation, error) {
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	if stamp := input.GetKanameSourceVersion(); stamp != nil {
		version := stamp.AsTime()
		if stamp.CheckValid() != nil || !registrationversion.Valid(version) ||
			input.GetCatalogRevision() != "" || input.GetRegistrationProof() != "" {
			return nil, apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", "/kanameSourceVersion", "FORMAT", "invalid native registration evidence")
		}
		return s.confirmNativeRegistration(ctx, caller, rpc, id, version)
	}
	if s.confirmation != nil && s.confirmation.config.NativeOnly {
		return nil, apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", "/kanameSourceVersion", "REQUIRED",
			"native registration requires kanameSourceVersion")
	}
	row, profile, err := s.authorizeConfirmation(ctx, caller, rpc, id)
	if err != nil {
		return nil, err
	}
	if !row.ParentConfirmed && rpc == store.ConfirmEnvironmentRPC {
		return nil, provisioningIncomplete()
	}
	if err := s.chargeRequest(ctx, caller, row.Address, true); err != nil {
		return nil, err
	}
	cfg := s.confirmation
	mutation := newConfirmation(caller, rpc, row.Address, input)
	query, kind := registrationQuery(rpc, row, cfg.config.ModelRevision, cfg.config.ModelDigest, caller.requestID)
	receipt, err := cfg.repo.FindConfirmationReceipt(ctx, mutation)
	if err != nil {
		if errors.Is(err, store.ErrIdempotencyConflict) {
			if current := registrationReadError(cfg.checkRegistry(ctx, query), true); current != nil {
				return nil, current
			}
		}
		return nil, confirmationError(err)
	}
	if receipt != nil {
		if err := cfg.checkRegistry(ctx, query); err != nil {
			return nil, registrationReadError(err, true)
		}
		return operationMessage(receipt)
	}
	checkRegistry := sync.OnceValue(func() error { return cfg.checkRegistry(ctx, query) })
	var liveAccessErr error
	proof, proofErr := cfg.config.Proofs.VerifyForConfirmation(input.GetRegistrationProof(), cfg.config.Now(), regproof.Attempt{
		Kind: kind, ResourceID: id, CatalogRevision: input.GetCatalogRevision(), Reservation: regproof.Address(row.Address),
		CreatedAt: row.CreatedAt, ActiveCatalogRevision: cfg.config.CatalogRevision, ProvisionerProfile: profile,
	}, func(checked regproof.Attempt) error {
		if err := registrationReadError(checkRegistry(), false); err != nil {
			return err
		}
		liveAccessErr = s.checkConfirmationAccess(ctx, caller, rpc, checked.Reservation.ApplicationID)
		return liveAccessErr
	})
	if liveAccessErr != nil {
		return nil, liveAccessErr
	}
	registryErr := checkRegistry()
	var initiatorAllowed bool
	if rpc == store.ConfirmEnvironmentRPC && !row.Confirmed {
		initiatorAllowed, err = cfg.environmentInitiatorAllowed(ctx, caller.actor, row)
		if err != nil {
			return nil, err
		}
	}
	receipt, err = cfg.repo.ConfirmRegistration(ctx, mutation,
		func(locked store.Registration, existing *store.Receipt) (store.ProofBinding, error) {
			if !sameReservation(row, locked) {
				return store.ProofBinding{}, provisioningIncomplete()
			}
			if existing != nil {
				return store.ProofBinding{}, registrationReadError(registryErr, true)
			}
			if rpc == store.ConfirmEnvironmentRPC && !locked.Confirmed {
				if row.Confirmed {
					return store.ProofBinding{}, apierror.Dependency()
				}
				if !initiatorAllowed {
					return store.ProofBinding{}, apierror.NotFound()
				}
			}
			if proofErr != nil {
				return store.ProofBinding{}, confirmationError(proofErr)
			}
			if !cfg.config.Now().Before(proof.ExpiresAt) {
				return store.ProofBinding{}, confirmationError(regproof.ErrEvidenceInvalid)
			}
			return store.ProofBinding{Issuer: proof.Issuer, Type: regproof.Type, JTI: proof.JTI, PayloadDigest: proof.ClaimsDigest}, registrationReadError(registryErr, false)
		})
	if err != nil {
		if errors.Is(err, store.ErrIdempotencyConflict) && registryErr != nil {
			return nil, registrationReadError(registryErr, true)
		}
		return nil, confirmationError(err)
	}
	return operationMessage(receipt)
}

func (c *confirmation) environmentInitiatorAllowed(ctx context.Context, provisioner access.Actor, row store.Registration) (bool, error) {
	origin, err := c.repo.ReadEnvironmentReservation(ctx, row.Address)
	if err != nil {
		return false, storageError(err)
	}
	kind, subject, ok := strings.Cut(origin.Creator.SubjectID, ":")
	if row.Creator == nil || *row.Creator != origin.Creator || !row.CreatedAt.Equal(origin.CommittedAt) || row.CreatedAt.IsZero() ||
		!ok || (kind != "service_account" && kind != "user") || origin.Creator.SubjectKind != kind ||
		!kanameIDPattern.MatchString(subject) || !kanameIDPattern.MatchString(origin.Creator.ClientID) {
		return false, apierror.Dependency()
	}
	var allowed bool
	switch origin.RPC {
	case store.CreateApplicationRPC:
		allowed, err = c.config.Initiators.CheckProjectEditor(ctx, provisioner, origin.Creator.SubjectID, row.Address.ProjectID)
	case store.CreateEnvironmentRPC:
		reservers, ok := c.config.Initiators.(EnvironmentReserverReader)
		if !ok {
			return false, apierror.Dependency()
		}
		allowed, err = reservers.CheckEnvironmentReserver(ctx, provisioner, origin.Creator.SubjectID, row.Address.ApplicationID)
	default:
		return false, apierror.Dependency()
	}
	if err != nil {
		return false, authorityError(err)
	}
	return allowed, nil
}

func (s *Service) authorizeConfirmation(ctx context.Context, caller attempt, rpc, id string) (store.Registration, string, error) {
	cfg := s.confirmation
	if cfg == nil {
		return store.Registration{}, "", apierror.NotFound()
	}
	profile := cfg.profiles[provisionerIdentity{caller.actor.SubjectID, caller.actor.ClientID}]
	if profile == "" {
		return store.Registration{}, "", apierror.NotFound()
	}
	if rpc == store.ConfirmApplicationRPC {
		if !applicationIDPattern.MatchString(id) {
			return store.Registration{}, "", apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/applicationId", "FORMAT", "invalid application ID")
		}
		if err := s.checkConfirmationAccess(ctx, caller, rpc, id); err != nil {
			return store.Registration{}, "", err
		}
	} else if !environmentIDPattern.MatchString(id) {
		return store.Registration{}, "", apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/environmentId", "FORMAT", "invalid environment ID")
	}
	row, err := cfg.repo.GetRegistration(ctx, rpc, id)
	if err != nil {
		return store.Registration{}, "", storageError(err)
	}
	if rpc == store.ConfirmEnvironmentRPC {
		address := row.Address
		if address.EnvironmentID != id || !validApplicationAddress(applicationAddress(address), address.ApplicationID) {
			return store.Registration{}, "", apierror.NotFound()
		}
		if err := s.checkConfirmationAccess(ctx, caller, rpc, address.ApplicationID); err != nil {
			return store.Registration{}, "", err
		}
		return row, profile, nil
	}
	if row.Creator == nil {
		return store.Registration{}, "", apierror.NotFound()
	}
	allowed, err := cfg.config.Initiators.CheckProjectEditor(ctx, caller.actor, row.Creator.SubjectID, row.Address.ProjectID)
	if err != nil {
		return store.Registration{}, "", authorityError(err)
	}
	if !allowed {
		return store.Registration{}, "", apierror.NotFound()
	}
	return row, profile, nil
}

func (s *Service) checkConfirmationAccess(ctx context.Context, caller attempt, rpc, applicationID string) error {
	relation := "v_confirmapplicationregistration"
	if rpc == store.ConfirmEnvironmentRPC {
		relation = "v_confirmenvironmentregistration"
	}
	return s.checkAccess(ctx, caller, "iori_application:"+applicationID, relation, "")
}

func newConfirmation(caller attempt, rpc string, address store.Address, input *ioriv1.ConfirmRegistrationInput) store.ConfirmationRequest {
	catalogRevision := input.GetCatalogRevision()
	hash := sha256.New()
	_, _ = hash.Write(binary.BigEndian.AppendUint64(nil, uint64(len(catalogRevision))))
	_, _ = hash.Write([]byte(catalogRevision))
	_, _ = hash.Write([]byte(input.GetRegistrationProof()))
	kind, _, _ := strings.Cut(caller.actor.SubjectID, ":")
	return store.ConfirmationRequest{
		Address: address, RPC: rpc, SubjectID: caller.actor.SubjectID, SubjectKind: kind, ClientID: caller.actor.ClientID,
		OwnerAccountID: caller.ownerAccount(address.AccountID), Key: caller.idempotencyKey,
		OperationID: ids.NewID("ior"), RequestID: caller.requestID, RequestHash: hash.Sum(nil), RuleVersion: confirmationRuleVersion,
	}
}

func registrationQuery(rpc string, row store.Registration, modelRevision, modelDigest, traceID string) (RegistrationQuery, regproof.Kind) {
	address := row.Address
	query := RegistrationQuery{
		Address: address, Ancestors: []string{"project:" + address.ProjectID, "account:" + address.AccountID},
		SourceVersion: row.CreatedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
		ModelRevision: modelRevision, ModelDigest: modelDigest, TraceID: traceID,
	}
	if rpc == store.ConfirmEnvironmentRPC {
		query.Object = "iori_environment:" + address.EnvironmentID
		query.Ancestors = append([]string{"iori_application:" + address.ApplicationID}, query.Ancestors...)
		return query, regproof.Environment
	}
	query.Object = "iori_application:" + address.ApplicationID
	return query, regproof.Application
}

func (c *confirmation) checkRegistry(ctx context.Context, query RegistrationQuery) error {
	started := c.config.Now()
	outbound := query
	outbound.Ancestors = slices.Clone(query.Ancestors)
	response, err := c.config.Registry.CheckRegistration(ctx, outbound)
	// Preserve the adapter's diagnosis for operator metrics. Untyped errors
	// and cancellation without an identified source remain unclassified.
	if source := apierror.SourceOf(err); source != "" {
		return apierror.DependencyFor(source, err)
	}
	if err != nil || ctx.Err() != nil {
		return apierror.Dependency()
	}
	if response.Outcome == RegistrationMismatch {
		return errRegistrationMismatch
	}
	if response.Outcome != RegistrationConfirmed || response.ModelRevision != query.ModelRevision || response.ModelDigest != query.ModelDigest ||
		response.NativeCreatorMatched != (query.ExpectedNativeCreator != "") ||
		response.ObservedAt.IsZero() || response.ObservedAt.Before(started) || response.ObservedAt.After(c.config.Now()) ||
		!completeRegistrationSnapshot(response.RegistrationQuery, query.Address.EnvironmentID != "") {
		return apierror.Dependency()
	}
	if response.Address != query.Address || response.Object != query.Object ||
		response.SourceVersion != query.SourceVersion || !slices.Equal(response.Ancestors, query.Ancestors) {
		return errRegistrationMismatch
	}
	return nil
}

func completeRegistrationSnapshot(query RegistrationQuery, environment bool) bool {
	address := query.Address
	_, validVersion := registrationversion.Parse(query.SourceVersion)
	if !validVersion ||
		!kanameIDPattern.MatchString(address.AccountID) || !kanameIDPattern.MatchString(address.ProjectID) ||
		!applicationIDPattern.MatchString(address.ApplicationID) {
		return false
	}
	ancestors := query.Ancestors
	if environment && len(ancestors) == 4 {
		kind, itemID, _ := strings.Cut(strings.TrimPrefix(query.Object, "iori_"), ":")
		if !strings.HasPrefix(query.Object, "iori_") || !vaultinput.ValidItemID(kind, itemID) ||
			!registrationObject(ancestors[0], "iori_environment:", environmentIDPattern) {
			return false
		}
		query.Object, ancestors = ancestors[0], ancestors[1:]
	}
	if environment {
		if len(ancestors) != 3 || !environmentIDPattern.MatchString(address.EnvironmentID) ||
			!registrationObject(query.Object, "iori_environment:", environmentIDPattern) ||
			!registrationObject(ancestors[0], "iori_application:", applicationIDPattern) {
			return false
		}
		ancestors = ancestors[1:]
	} else if len(ancestors) != 2 || address.EnvironmentID != "" ||
		!registrationObject(query.Object, "iori_application:", applicationIDPattern) {
		return false
	}
	return registrationObject(ancestors[0], "project:", kanameIDPattern) && registrationObject(ancestors[1], "account:", kanameIDPattern)
}

func registrationObject(value, prefix string, idPattern *regexp.Regexp) bool {
	id, ok := strings.CutPrefix(value, prefix)
	return ok && idPattern.MatchString(id)
}

func registrationReadError(err error, replay bool) error {
	if !errors.Is(err, errRegistrationMismatch) {
		return err
	}
	if replay {
		return apierror.NotFound()
	}
	return provisioningIncomplete()
}

func sameReservation(a, b store.Registration) bool {
	if a.Address != b.Address || !a.CreatedAt.Equal(b.CreatedAt) || a.ParentConfirmed != b.ParentConfirmed {
		return false
	}
	if a.Creator == nil || b.Creator == nil {
		return a.Creator == nil && b.Creator == nil
	}
	return *a.Creator == *b.Creator
}

func provisioningIncomplete() error {
	return apierror.Detail(codes.FailedPrecondition, "PROVISIONING_INCOMPLETE", "registration is incomplete", "complete_registration", false)
}

func confirmationError(err error) error {
	switch {
	case errors.Is(err, regproof.ErrEvidenceInvalid), errors.Is(err, store.ErrProofConflict):
		return apierror.Field(codes.InvalidArgument, "EVIDENCE_INVALID", "/registrationProof", "FORMAT", "registration evidence is invalid")
	case errors.Is(err, regproof.ErrProvisioningIncomplete), errors.Is(err, store.ErrRegistrationParentUnconfirmed):
		return provisioningIncomplete()
	default:
		return reservationError(err)
	}
}
