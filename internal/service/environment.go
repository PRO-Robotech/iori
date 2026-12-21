// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/replaceoperation"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	readEnvironment        = "v_readenvironment"
	readEnvironmentSummary = "v_readenvironmentsummary"
	writeSpec              = "v_writespec"
	requestDatabase        = "v_requestdatabase"
	useImageRepository     = "v_useimagerepository"
)

var (
	environmentIDPattern = regexp.MustCompile(`^ien-[0-9a-hjkmnp-tv-z]{17}$`)
	idempotencyPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{15,127}$`)
)

type Repository interface {
	GetEnvironment(context.Context, string) (store.Environment, error)
	ReadEnvironment(context.Context, store.Address) (store.Environment, *store.Snapshot, error)
	FindReceipt(context.Context, store.Address, string, string, string) (*store.Receipt, error)
	LocateReceipt(context.Context, string) (*store.ReceiptScope, error)
	GetReceipt(context.Context, string) (*store.Receipt, error)
	Replace(context.Context, store.ReplaceRequest, func(*store.Snapshot, *store.Receipt) (store.Decision, error)) (*store.Receipt, error)
}

type environmentMetadataRepository interface {
	ReadEnvironmentMetadata(context.Context, store.Address) (store.Environment, error)
}

// Registration confirms the exact registered hierarchy and active Kaname parents.
type Registration interface {
	Confirmed(context.Context, store.Address) (bool, error)
}

// ManifestChecker returns the first definitively unavailable component. If all
// components pass, a trusted profile also returns the earliest proof expiration.
type ManifestChecker interface {
	CheckWithEvidence(context.Context, store.Environment, *ioriv1.ApplicationSpec) (string, time.Time, error)
}

// SpecRules selects the rule for new writes while retaining rules used by receipts.
type SpecRules struct {
	CurrentVersion         int64
	Normalize              func(*ioriv1.ApplicationSpec, int64) (spec.Normalized, error)
	SelectWriteVersion     func(*ioriv1.ApplicationSpec) int64
	OffersDatabase         DatabaseOffer
	DatabaseInstallationID string
}

// DatabaseOffer confirms the exact class for this Environment and actor. A
// zero expiry is a definitive denial. A nonzero expiry bounds a positive
// provider observation.
type DatabaseOffer func(ctx context.Context, actor access.Actor, address store.Address, environmentVersion time.Time, rpc, class string) (time.Time, error)

func (r SpecRules) writeVersion(input *ioriv1.ApplicationSpec) int64 {
	if r.SelectWriteVersion != nil {
		return r.SelectWriteVersion(input)
	}
	return r.CurrentVersion
}

type Service struct {
	ioriv1.UnimplementedEnvironmentServiceServer
	repo               Repository
	authority          access.Authority
	registration       Registration
	manifests          ManifestChecker
	routes             RouteAuthority
	bindings           BindingAuthority
	preconditions      *PreconditionKeys
	rules              SpecRules
	reservations       *reservations
	confirmation       *confirmation
	workloadEnrollment *workloadEnrollmentService
	catalog            *catalog
	history            *history
	audit              *audit
	managedIssuer      ManagedIssuerLookup
	assignments        *assignments
	barriers           *assignmentBarriers
	statuses           *statusReports
	statusReads        RevisionStatusRepository
	withdrawal         *environmentWithdrawal

	applicationMetrics  ApplicationMetricsReader
	workloadUsage       *workloadUsage
	ingressLogs         IngressLogsReader
	workloadLogs        WorkloadLogsReader
	databaseOrderStatus *databaseOrderStatusReader
	databaseMetrics     DatabaseMetricsReader
	databaseMigration   DatabaseMigrationAuthority
	vault               *vaultResources
	requestQuota        RequestQuota
}

func New(repo Repository, authority access.Authority, registration Registration, manifests ManifestChecker, keys *PreconditionKeys, rules SpecRules) (*Service, error) {
	if repo == nil || authority == nil || registration == nil || manifests == nil || keys == nil || rules.CurrentVersion < 1 || rules.Normalize == nil {
		return nil, errors.New("deployment service requires storage, authorities, precondition keys, and versioned spec rules")
	}
	return &Service{repo: repo, authority: authority, registration: registration, manifests: manifests, preconditions: keys, rules: rules}, nil
}

type attemptKey struct{}

type attempt struct {
	actor          access.Actor
	requestID      string
	idempotencyKey string
	surface        string
}

func WithAttempt(ctx context.Context, actor access.Actor, requestID, key, surface string) context.Context {
	ctx = access.WithTraceID(ctx, requestID)
	return context.WithValue(ctx, attemptKey{}, attempt{actor, requestID, key, surface})
}

func publicAttempt(ctx context.Context) (attempt, error) {
	caller, ok := ctx.Value(attemptKey{}).(attempt)
	if !ok || caller.actor.SubjectID == "" || caller.actor.ClientID == "" {
		return attempt{}, apierror.Authentication()
	}
	if caller.surface != store.PublicAudience {
		return attempt{}, apierror.NotFound()
	}
	return caller, nil
}

func publicMutationAttempt(ctx context.Context) (attempt, error) {
	caller, err := publicAttempt(ctx)
	if err == nil && !idempotencyPattern.MatchString(caller.idempotencyKey) {
		err = apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/idempotencyKey", "FORMAT", "provide a valid idempotency key")
	}
	return caller, err
}

func (a attempt) ownerAccount(targetAccount string) string {
	if a.actor.AccountID != "" {
		return a.actor.AccountID
	}
	// The pinned interactive profile binds the user but omits an active
	// Account claim. Its effective scope is the authoritatively resolved target.
	return targetAccount
}

func (s *Service) checkAccess(ctx context.Context, caller attempt, object, relation, visibleRelation string) error {
	allowed, err := s.authority.Check(ctx, caller.actor, object, relation)
	if err != nil {
		return authorityErrorFrom(err, apierror.SourceKaname)
	}
	if allowed {
		return nil
	}
	if visibleRelation != "" {
		visible, err := s.authority.Check(ctx, caller.actor, object, visibleRelation)
		if err != nil {
			return authorityErrorFrom(err, apierror.SourceKaname)
		}
		if visible {
			return apierror.Forbidden()
		}
	}
	return apierror.NotFound()
}

func (s *Service) authorizedEnvironment(ctx context.Context, caller attempt, id, relation string, reportWriteProblems bool) (store.Environment, error) {
	if !environmentIDPattern.MatchString(id) {
		return store.Environment{}, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/environmentId", "FORMAT", "invalid environment ID")
	}
	var visibleRelation string
	if reportWriteProblems {
		visibleRelation = readEnvironment
	}
	decision := s.checkAccess(ctx, caller, "iori_environment:"+id, relation, visibleRelation)
	if decision != nil && status.Code(decision) != codes.PermissionDenied {
		return store.Environment{}, decision
	}
	env, err := s.registeredEnvironment(ctx, id, reportWriteProblems && decision == nil)
	if err != nil {
		return store.Environment{}, err
	}
	if !env.Confirmed {
		return store.Environment{}, apierror.Detail(codes.FailedPrecondition, "PROVISIONING_INCOMPLETE",
			"environment registration is incomplete", "complete_registration", false)
	}
	return env, decision
}

func (s *Service) registeredEnvironment(ctx context.Context, id string, allowPending bool) (store.Environment, error) {
	env, err := s.repo.GetEnvironment(ctx, id)
	if err != nil {
		return store.Environment{}, storageError(err)
	}
	if !env.Confirmed && !allowPending {
		return store.Environment{}, apierror.NotFound()
	}
	registered, err := s.registration.Confirmed(ctx, env.Address)
	if err != nil {
		return store.Environment{}, authorityError(err)
	}
	if !registered {
		return store.Environment{}, apierror.NotFound()
	}
	return env, nil
}

type environmentReadAccess uint8

const (
	environmentReadDenied environmentReadAccess = iota
	environmentReadFull
	environmentReadSummary
)

// environmentReadPermission applies only to Get and confirmed rows in List.
func (s *Service) environmentReadPermission(ctx context.Context, caller attempt, id string) (environmentReadAccess, error) {
	object := "iori_environment:" + id
	full, err := s.authority.Check(ctx, caller.actor, object, readEnvironment)
	if err != nil {
		return environmentReadDenied, err
	}
	if full {
		return environmentReadFull, nil
	}
	userID, human := strings.CutPrefix(caller.actor.SubjectID, "user:")
	if !human || userID == "" {
		return environmentReadDenied, nil
	}
	summary, err := s.authority.Check(ctx, caller.actor, object, readEnvironmentSummary)
	if err != nil || !summary {
		return environmentReadDenied, err
	}
	return environmentReadSummary, nil
}

func (s *Service) authorizeEnvironmentGet(ctx context.Context, caller attempt, id string) (store.Address, environmentReadAccess, error) {
	if !environmentIDPattern.MatchString(id) {
		return store.Address{}, environmentReadDenied, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/environmentId", "FORMAT", "invalid environment ID")
	}
	permission, err := s.environmentReadPermission(ctx, caller, id)
	if err != nil {
		return store.Address{}, environmentReadDenied, authorityErrorFrom(err, apierror.SourceKaname)
	}
	if permission == environmentReadDenied {
		return store.Address{}, environmentReadDenied, apierror.NotFound()
	}
	env, err := s.registeredEnvironment(ctx, id, false)
	if err != nil {
		return store.Address{}, environmentReadDenied, err
	}
	address := env.Address
	if permission == environmentReadSummary && (address.EnvironmentID != id || !validApplicationAddress(applicationAddress(address), address.ApplicationID)) {
		return store.Address{}, environmentReadDenied, apierror.NotFound()
	}
	return address, permission, nil
}

func (s *Service) Get(ctx context.Context, request *ioriv1.GetEnvironmentRequest) (*ioriv1.EnvironmentView, error) {
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	address, permission, err := s.authorizeEnvironmentGet(ctx, caller, request.GetEnvironmentId())
	if err != nil {
		if s.catalog != nil && status.Code(err) == codes.NotFound {
			return s.readEnvironmentDraft(ctx, caller, request.GetEnvironmentId())
		}
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return nil, err
	}
	if permission == environmentReadSummary {
		return s.readEnvironmentSummary(ctx, address)
	}
	env, current, err := s.repo.ReadEnvironment(ctx, address)
	if err != nil {
		return nil, storageError(err)
	}
	if !env.Confirmed {
		return nil, apierror.NotFound()
	}
	result := &ioriv1.EnvironmentView{
		Environment: environmentMessage(env),
		SpecState:   proto.String("absent"),
	}
	var revision int64
	if current != nil {
		revision = current.Revision
		result.SpecState = proto.String("present")
		result.Current, err = snapshotMessage(current)
		if err != nil {
			return nil, apierror.Internal()
		}
		if installation := s.rules.DatabaseInstallationID; installation != "" {
			a := env.Address
			for _, order := range result.Current.GetSpec().GetDatabaseRequests() {
				source := databaseidentity.SourceID(installation, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, order.GetId())
				if source == "" {
					return nil, apierror.Internal()
				}
				result.DatabaseOrderTargets = append(result.DatabaseOrderTargets, &ioriv1.DatabaseOrderTarget{
					RequestId: order.GetId(), SourceId: source,
				})
			}
		}
	}
	key, err := s.preconditions.sign(env.Address, revision)
	if err != nil {
		return nil, apierror.Internal()
	}
	result.WritePrecondition = proto.String(key)
	return result, nil
}

func (s *Service) readEnvironmentSummary(ctx context.Context, address store.Address) (*ioriv1.EnvironmentView, error) {
	repo, ok := s.repo.(environmentMetadataRepository)
	if !ok {
		return nil, apierror.Dependency()
	}
	env, err := repo.ReadEnvironmentMetadata(ctx, address)
	if err != nil {
		return nil, storageError(err)
	}
	if !env.Confirmed || env.Address != address {
		return nil, apierror.NotFound()
	}
	return &ioriv1.EnvironmentView{Environment: environmentMessage(env), SpecState: proto.String("restricted")}, nil
}

func (s *Service) readEnvironmentDraft(ctx context.Context, caller attempt, id string) (*ioriv1.EnvironmentView, error) {
	env, err := s.repo.GetEnvironment(ctx, id)
	if err != nil {
		return nil, storageError(err)
	}
	if env.Confirmed {
		return nil, apierror.NotFound()
	}
	allowed, err := s.authorizedApplicationDraftEnvironment(ctx, caller, env)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, apierror.NotFound()
	}
	if err := s.chargeRequest(ctx, caller, env.Address, false); err != nil {
		return nil, err
	}
	env, _, err = s.repo.ReadEnvironment(ctx, env.Address)
	if err != nil {
		return nil, storageError(err)
	}
	if env.Confirmed {
		return nil, apierror.NotFound()
	}
	return &ioriv1.EnvironmentView{Environment: environmentMessage(env)}, nil
}

func (s *Service) ValidateSpec(ctx context.Context, request *ioriv1.ValidateSpecRequest) (*ioriv1.ValidateSpecReply, error) {
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	env, err := s.authorizedEnvironment(ctx, caller, request.GetEnvironmentId(), writeSpec, true)
	if err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, env.Address, false); err != nil {
		return nil, err
	}
	ruleVersion := s.rules.writeVersion(request.GetSpec())
	normalized, err := s.rules.Normalize(request.GetSpec(), ruleVersion)
	if err != nil {
		return nil, specError(err, "")
	}
	// Validation must also detect omission of all previously saved orders.
	// The authoritative read prevents a legacy declaration from appearing
	// deployable on an environment that already has database orders.
	var offerUntil time.Time
	if orders := normalized.Spec.GetDatabaseRequests(); s.rules.CurrentVersion >= spec.Version4 || len(orders) > 0 {
		_, current, err := s.repo.ReadEnvironment(ctx, env.Address)
		if err != nil {
			return nil, storageError(err)
		}
		offerUntil, err = s.authorizeDatabaseRequests(ctx, caller.actor, env, ioriv1.EnvironmentService_ValidateSpec_FullMethodName, current, orders)
		if err != nil {
			if errors.Is(err, store.ErrDatabaseRequestsImmutable) {
				return nil, databaseRequestsImmutable("")
			}
			return nil, storageError(err)
		}
	}
	usableUntil, validationErr := s.validateSpecReferences(ctx, caller.actor, env, request.GetSpec(), normalized.Spec,
		ioriv1.EnvironmentService_ValidateSpec_FullMethodName, "")
	if validationErr != nil && status.Code(validationErr) != codes.FailedPrecondition {
		return nil, validationErr
	}
	current, err := s.repo.GetEnvironment(ctx, env.Address.EnvironmentID)
	if err != nil {
		return nil, storageError(err)
	}
	if !current.Confirmed || current.Address != env.Address || current.TrustedBuild != env.TrustedBuild ||
		(!offerUntil.IsZero() && !sameDatabaseOfferOrigin(env, current)) ||
		current.TrustedBuildGeneration != env.TrustedBuildGeneration ||
		!slices.Equal(current.Platforms, env.Platforms) || proofExpired(usableUntil) {
		return nil, apierror.Dependency()
	}
	if proofExpired(offerUntil) {
		return nil, apierror.DependencyFor(apierror.SourceDatabaseResolver, access.ErrUnavailable)
	}
	if validationErr != nil {
		return nil, validationErr
	}
	return &ioriv1.ValidateSpecReply{Valid: proto.Bool(true), NormalizationVersion: ruleVersion, Spec: normalized.Spec}, nil
}

func (s *Service) ReplaceSpec(ctx context.Context, request *ioriv1.ReplaceSpecRequest) (*operation.Operation, error) {
	caller, err := publicMutationAttempt(ctx)
	if err != nil {
		return nil, err
	}
	env, err := s.authorizedEnvironment(ctx, caller, request.GetEnvironmentId(), writeSpec, true)
	if err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, env.Address, true); err != nil {
		return nil, err
	}
	input := request.GetInput()
	ownerAccount := caller.ownerAccount(env.Address.AccountID)
	existing, err := s.repo.FindReceipt(ctx, env.Address, caller.actor.SubjectID, caller.idempotencyKey, ownerAccount)
	if err != nil {
		return nil, storageError(err)
	}
	if existing != nil {
		if err := s.compareReceipt(env.Address, input, existing); err != nil {
			return nil, err
		}
		return operationMessage(existing)
	}

	proposed, orders, prepareErr := s.prepare(ctx, caller.actor, env, input)
	var orderErr error
	var offerUntil time.Time
	if prepareErr == nil && len(orders) != 0 {
		// Read the exact CAS base before asking Kaname. The write transaction
		// uses this result only if its locked head still has that revision.
		observed, current, err := s.repo.ReadEnvironment(ctx, env.Address)
		switch {
		case err != nil:
			orderErr = storageError(err)
		case !observed.Confirmed || observed.Address != env.Address || !sameDatabaseOfferOrigin(env, observed):
			orderErr = apierror.Dependency()
		case databaseRequestBase(current) != proposed.ExpectedRevision:
			orderErr = store.ErrRevisionConflict
		default:
			offerUntil, orderErr = s.authorizeDatabaseRequests(ctx, caller.actor, env, ioriv1.EnvironmentService_ReplaceSpec_FullMethodName, current, orders)
		}
	}
	// A dependency can reject the caller after initial authorization. A
	// receipt committed by another attempt cannot override that rejection.
	if status.Code(prepareErr) == codes.Unauthenticated {
		return nil, prepareErr
	}
	if status.Code(orderErr) == codes.Unauthenticated {
		return nil, orderErr
	}
	kind, _, _ := strings.Cut(caller.actor.SubjectID, ":")
	operationID := replaceoperation.ID(env.Address.EnvironmentID, caller.actor.SubjectID, ownerAccount, caller.idempotencyKey)
	if operationID == "" {
		operationID = ids.NewID("ior")
	}
	receipt, err := s.repo.Replace(ctx, store.ReplaceRequest{
		Address: env.Address, SubjectID: caller.actor.SubjectID, ClientID: caller.actor.ClientID, SubjectKind: kind,
		OwnerAccountID: ownerAccount,
		Key:            caller.idempotencyKey, OperationID: operationID, RequestID: caller.requestID,
		ExpectedPlatforms: env.Platforms, ExpectedTrustedBuild: env.TrustedBuild,
		ExpectedTrustedBuildGeneration: env.TrustedBuildGeneration, ExpectedTrustedBuildPolicyDigest: env.TrustedBuildPolicyDigest,
	}, func(current *store.Snapshot, currentReceipt *store.Receipt) (store.Decision, error) {
		if currentReceipt != nil {
			return store.Decision{}, s.compareReceipt(env.Address, input, currentReceipt)
		}
		if prepareErr == nil && proposed.ExpectedRevision == databaseRequestBase(current) {
			if orderErr != nil {
				return store.Decision{}, orderErr
			}
			if proofExpired(offerUntil) {
				return store.Decision{}, apierror.DependencyFor(apierror.SourceDatabaseResolver, access.ErrUnavailable)
			}
			if len(orders) == 0 {
				if _, err := appendedDatabaseRequests(current, orders); err != nil {
					return store.Decision{}, err
				}
			}
		}
		return proposed, prepareErr
	})
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) && apierror.SourceOf(prepareErr) != "" {
			// The receipt lookup remains mandatory to recover a concurrent
			// commit. A spent request budget cannot yield such a receipt.
			return nil, prepareErr
		}
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) && apierror.SourceOf(orderErr) != "" {
			return nil, orderErr
		}
		if errors.Is(err, store.ErrAssignmentConflict) {
			return nil, assignmentError(err)
		}
		var binding *store.VaultBindingUnavailableError
		if errors.As(err, &binding) {
			for i, component := range input.GetSpec().GetComponents() {
				for j, ref := range component.GetBindings() {
					if ref.GetKind() == binding.Kind && ref.GetRef().GetId() == binding.ItemID &&
						ref.GetRef().GetVersion() == binding.Version && ref.GetKey() == binding.Key {
						return nil, bindingUnavailable(fmt.Sprintf("/spec/components/%d/bindings/%d", i, j))
					}
				}
			}
			return nil, apierror.Dependency()
		}
		var conflict *store.RunKeyConflictError
		if errors.As(err, &conflict) {
			for index, component := range input.GetSpec().GetComponents() {
				if component.GetComponentId() == conflict.ComponentID {
					return nil, apierror.Field(codes.FailedPrecondition, "RUN_KEY_CONFLICT",
						fmt.Sprintf("/spec/components/%d/runKey", index), "CONFLICT", "job run key has a different definition or has been replaced")
				}
			}
			return nil, apierror.Dependency()
		}
		return nil, storageError(err)
	}
	return operationMessage(receipt)
}

func (s *Service) prepare(ctx context.Context, actor access.Actor, env store.Environment, input *ioriv1.ReplaceSpecInput) (
	store.Decision, []*ioriv1.DatabaseRequest, error,
) {
	base, valid := s.preconditions.open(input.GetWritePrecondition(), env.Address)
	if !valid {
		return store.Decision{}, nil, apierror.Field(codes.InvalidArgument, "INVALID_PRECONDITION", "/writePrecondition", "FORMAT", "invalid write precondition")
	}
	ruleVersion := s.rules.writeVersion(input.GetSpec())
	normalized, err := s.rules.Normalize(input.GetSpec(), ruleVersion)
	if err != nil {
		return store.Decision{}, nil, specError(err, "/spec")
	}
	usableUntil, err := s.validateSpecReferences(ctx, actor, env, input.GetSpec(), normalized.Spec,
		ioriv1.EnvironmentService_ReplaceSpec_FullMethodName, "/spec")
	if err != nil {
		return store.Decision{}, nil, err
	}
	return store.Decision{
		ExpectedRevision: base,
		Snapshot: &store.Snapshot{
			NormalizationVersion: ruleVersion, Digest: normalized.Digest, Spec: normalized.JSON,
			ComponentFingerprints: normalized.ComponentFingerprints,
		},
		RequestHash: comparisonHash(base, normalized.JSON), RuleVersion: ruleVersion,
		TrustedBuildUsableUntil: usableUntil,
	}, normalized.Spec.GetDatabaseRequests(), nil
}

func databaseRequestBase(current *store.Snapshot) int64 {
	if current == nil {
		return 0
	}
	return current.Revision
}

func appendedDatabaseRequests(current *store.Snapshot, orders []*ioriv1.DatabaseRequest) ([]*ioriv1.DatabaseRequest, error) {
	var saved []*ioriv1.DatabaseRequest
	if current != nil && current.NormalizationVersion >= spec.Version4 {
		var declaration ioriv1.ApplicationSpec
		if current.NormalizationVersion != spec.Version4 || protojson.Unmarshal(current.Spec, &declaration) != nil ||
			declaration.GetSchemaVersion() != "2" || len(declaration.GetDatabaseRequests()) == 0 {
			return nil, apierror.Dependency()
		}
		saved = declaration.GetDatabaseRequests()
	}
	for _, existing := range saved {
		if !slices.ContainsFunc(orders, func(order *ioriv1.DatabaseRequest) bool { return proto.Equal(order, existing) }) {
			return nil, store.ErrDatabaseRequestsImmutable
		}
	}
	var added []*ioriv1.DatabaseRequest
	for _, order := range orders {
		if !slices.ContainsFunc(saved, func(existing *ioriv1.DatabaseRequest) bool { return proto.Equal(existing, order) }) {
			added = append(added, order)
		}
	}
	return added, nil
}

func sameDatabaseOfferOrigin(a, b store.Environment) bool {
	return a.NativeSourceVersion.Equal(b.NativeSourceVersion) && a.CreatedAt.Equal(b.CreatedAt)
}

func (s *Service) authorizeDatabaseRequests(ctx context.Context, actor access.Actor, env store.Environment, rpc string,
	current *store.Snapshot, orders []*ioriv1.DatabaseRequest,
) (time.Time, error) {
	address := env.Address
	added, err := appendedDatabaseRequests(current, orders)
	if err != nil || len(added) == 0 {
		return time.Time{}, err
	}
	if s.rules.OffersDatabase == nil {
		return time.Time{}, apierror.Forbidden()
	}
	for _, order := range added {
		if order.GetClass() != spec.DatabaseClassPostgresSmall {
			return time.Time{}, apierror.Forbidden()
		}
	}
	if err := s.checkDatabaseRequestGrant(ctx, actor, address); err != nil {
		return time.Time{}, err
	}
	// Use the same immutable version as the registration adapter. The first
	// spec may request a database before an assignment or workload exists.
	version := env.NativeSourceVersion
	if version.IsZero() {
		version = env.CreatedAt.UTC().Truncate(time.Second)
	}
	if !env.Confirmed || !registrationversion.Valid(version) {
		return time.Time{}, apierror.DependencyFor(apierror.SourcePostgreSQL, access.ErrUnavailable)
	}
	expiresAt, err := s.rules.OffersDatabase(ctx, actor, address, version, rpc, spec.DatabaseClassPostgresSmall)
	if err != nil {
		return time.Time{}, authorityErrorFrom(err, apierror.SourceDatabaseResolver)
	}
	if expiresAt.IsZero() {
		return time.Time{}, apierror.Forbidden()
	}
	if err := s.checkDatabaseRequestGrant(ctx, actor, address); err != nil {
		return time.Time{}, err
	}
	if ctx.Err() != nil || proofExpired(expiresAt) {
		return time.Time{}, apierror.DependencyFor(apierror.SourceDatabaseResolver, access.ErrUnavailable)
	}
	return expiresAt, nil
}

func (s *Service) checkDatabaseRequestGrant(ctx context.Context, actor access.Actor, address store.Address) error {
	allowed, err := s.authority.Check(ctx, actor, "iori_environment:"+address.EnvironmentID, requestDatabase)
	if err != nil {
		return authorityErrorFrom(err, apierror.SourceKaname)
	}
	if !allowed {
		return apierror.Forbidden()
	}
	return nil
}

func (s *Service) validateSpecReferences(ctx context.Context, actor access.Actor, env store.Environment, input, normalized *ioriv1.ApplicationSpec,
	rpc, prefix string,
) (time.Time, error) {
	if err := s.authorizeApplicationImages(ctx, actor, env.Address, normalized); err != nil {
		return time.Time{}, err
	}
	usableUntil, err := s.checkImages(ctx, env, input, normalized, prefix)
	if err != nil {
		return time.Time{}, err
	}
	if err := s.checkRouteReferences(ctx, actor, env.Address, input, normalized, rpc, prefix); err != nil {
		return time.Time{}, err
	}
	if err := s.checkBindingReferences(ctx, actor, env.Address, input, rpc, prefix); err != nil {
		return time.Time{}, err
	}
	if proofExpired(usableUntil) {
		return time.Time{}, apierror.Dependency()
	}
	return usableUntil, nil
}

// authorizeApplicationImages runs on the normalized spec and the confirmed
// environment address, before requesting any manifest metadata.
func (s *Service) authorizeApplicationImages(ctx context.Context, actor access.Actor, address store.Address, normalized *ioriv1.ApplicationSpec) error {
	repository, valid := registry.ApplicationRepository(address)
	needsAccess := false
	for _, component := range normalized.GetComponents() {
		image, err := spec.ParseImage(component.GetImage())
		if err != nil {
			return apierror.Internal()
		}
		if !registry.IsApplicationRepository(image.Repository) {
			continue
		}
		if !valid || image.Repository != repository {
			return apierror.Forbidden()
		}
		needsAccess = true
	}
	if !needsAccess {
		return nil
	}
	allowed, err := s.authority.Check(ctx, actor, "iori_application:"+address.ApplicationID, useImageRepository)
	if err != nil {
		return authorityErrorFrom(err, apierror.SourceKaname)
	}
	if !allowed {
		return apierror.Forbidden()
	}
	return nil
}

func (s *Service) compareReceipt(address store.Address, input *ioriv1.ReplaceSpecInput, receipt *store.Receipt) error {
	base, valid := s.preconditions.open(input.GetWritePrecondition(), address)
	normalized, err := s.rules.Normalize(input.GetSpec(), receipt.RuleVersion)
	var violation *spec.Violation
	if err != nil && !errors.As(err, &violation) {
		return apierror.Dependency()
	}
	if !valid || err != nil || !bytes.Equal(receipt.RequestHash, comparisonHash(base, normalized.JSON)) {
		return apierror.Detail(codes.Aborted, "IDEMPOTENCY_CONFLICT", "idempotency key refers to another request", "use_new_key", false)
	}
	return nil
}

func comparisonHash(base int64, canonical []byte) []byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("iori/replace-spec/v1\x00" + strconv.FormatInt(base, 10) + "\x00"))
	_, _ = hash.Write(canonical)
	return hash.Sum(nil)
}

func (s *Service) checkImages(ctx context.Context, env store.Environment, original, normalized *ioriv1.ApplicationSpec, prefix string) (time.Time, error) {
	component, usableUntil, err := s.manifests.CheckWithEvidence(ctx, env, normalized)
	if err != nil {
		return time.Time{}, apierror.DependencyFor(apierror.SourceOCIResolver, err)
	}
	if component == "" {
		proofRequired := env.TrustedBuild != (store.TrustedBuildPolicy{})
		hasProof := !usableUntil.IsZero()
		if proofRequired != hasProof || proofExpired(usableUntil) {
			return time.Time{}, apierror.Dependency()
		}
		return usableUntil, nil
	}
	for i, candidate := range original.Components {
		if candidate.ComponentId == component {
			return time.Time{}, apierror.Field(codes.FailedPrecondition, "IMAGE_UNAVAILABLE_TO_TARGET",
				fmt.Sprintf("%s/components/%d/image", prefix, i), "NOT_AVAILABLE", "image is unavailable for this environment")
		}
	}
	return time.Time{}, apierror.Dependency()
}

func proofExpired(usableUntil time.Time) bool {
	return !usableUntil.IsZero() && !time.Now().Before(usableUntil)
}

func environmentMessage(env store.Environment) *ioriv1.Environment {
	registration := "pending"
	if env.Confirmed {
		registration = "confirmed"
	}
	return &ioriv1.Environment{
		Id: env.Address.EnvironmentID, AccountId: env.Address.AccountID, ProjectId: env.Address.ProjectID,
		ApplicationId: env.Address.ApplicationID, Name: env.Name, Registration: registration,
		CreatedAt: timestamppb.New(env.CreatedAt.Truncate(time.Second)),
	}
}

func snapshotMessage(snapshot *store.Snapshot) (*ioriv1.SpecSnapshot, error) {
	spec := new(ioriv1.ApplicationSpec)
	if err := protojson.Unmarshal(snapshot.Spec, spec); err != nil {
		return nil, err
	}
	fingerprints := make([]*ioriv1.ComponentFingerprint, 0, len(snapshot.ComponentFingerprints))
	for id, digest := range snapshot.ComponentFingerprints {
		fingerprints = append(fingerprints, &ioriv1.ComponentFingerprint{ComponentId: id, Fingerprint: digest})
	}
	slices.SortFunc(fingerprints, func(a, b *ioriv1.ComponentFingerprint) int {
		return strings.Compare(a.ComponentId, b.ComponentId)
	})
	return &ioriv1.SpecSnapshot{
		Revision: snapshot.Revision, CreatedAt: timestamppb.New(snapshot.CreatedAt),
		SpecDigest: snapshot.Digest, NormalizationVersion: snapshot.NormalizationVersion,
		Spec: spec, ComponentFingerprints: fingerprints,
	}, nil
}

func specError(err error, prefix string) error {
	var violation *spec.Violation
	if errors.As(err, &violation) {
		return apierror.Field(codes.InvalidArgument, "SPEC_INVALID", prefix+violation.Field, violation.Reason, violation.Description)
	}
	return apierror.Internal()
}

func databaseRequestsImmutable(prefix string) error {
	return apierror.Field(codes.FailedPrecondition, "DATABASE_REQUESTS_IMMUTABLE", prefix+"/databaseRequests", "CONFLICT",
		"keep all existing database request IDs and classes")
}

func storageError(err error) error {
	switch {
	case apierror.SourceOf(err) != "":
		return apierror.DependencyFor("", err)
	case errors.Is(err, store.ErrNotFound):
		return apierror.NotFound()
	case errors.Is(err, store.ErrRevisionConflict):
		return apierror.Detail(codes.Aborted, "SPEC_CONFLICT", "environment revision changed", "reread_target", false)
	case errors.Is(err, store.ErrRouteRetirementLimit):
		return apierror.Detail(codes.ResourceExhausted, "RESOURCE_LIMIT", "route retirement limit reached", "contact_operator", false)
	case errors.Is(err, store.ErrDatabaseRequestsImmutable):
		return databaseRequestsImmutable("/spec")
	case errors.Is(err, store.ErrProfileChanged), errors.Is(err, store.ErrManifestEvidenceExpired), errors.Is(err, store.ErrCatalogDeadline),
		errors.Is(err, store.ErrTrustedBuildTransition), errors.Is(err, store.ErrTrustedBuildOwnerFences):
		return apierror.Dependency()
	case errors.Is(err, store.ErrWALUnavailable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return postgresDependency(err)
	default:
		if classified := apierror.Exposed(err); classified != nil {
			return classified
		}
		return postgresDependency(err)
	}
}

func postgresDependency(err error) error {
	if errors.Is(err, store.ErrWALAuthorityUnavailable) {
		return apierror.DependencyFor(apierror.SourceWALAuthority, err)
	}
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) && pgError.Code == "53100" {
		return apierror.DependencyFor(apierror.SourceStorageCapacity, err)
	}
	return apierror.DependencyFor(apierror.SourcePostgreSQL, err)
}

func authorityError(err error) error {
	return authorityErrorFrom(err, "")
}

func authorityErrorFrom(err error, source apierror.DependencySource) error {
	if apierror.SourceOf(err) != "" {
		return apierror.DependencyFor(source, err)
	}
	if errors.Is(err, access.ErrUnauthenticated) {
		return apierror.Authentication()
	}
	if source == "" {
		return apierror.Dependency()
	}
	return apierror.DependencyFor(source, err)
}
