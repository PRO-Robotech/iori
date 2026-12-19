// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package dborderbridge reconciles externally admitted, immutable database orders.
package dborderbridge

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// Registry persists independently verified evidence in the external owner.
// Find and Accept return only WAL-confirmed order state.
type Registry interface {
	resourceRegistry
	Accept(context.Context, dborderowner.Admission, []byte) (dborderowner.AcceptedOrder, error)
	Publish(context.Context, dborderowner.Key, string, dborderowner.Resources, dborderowner.Binding, []byte) (dborderowner.Publication, error)
}

type resourceRegistry interface {
	Find(context.Context, dborderowner.Key) (dborderowner.Order, error)
	ExpectedBinding(dborderowner.Key) (dborderowner.Binding, error)
	PinResources(context.Context, dborderowner.Key, string, dborderowner.Resources, []byte) (dborderowner.Resources, error)
}

// AdmissionAuthority issues a separately authorized durable order decision.
// The registry independently verifies its proof before accepting the order.
type AdmissionAuthority interface {
	Admit(context.Context, SourceOrder) (dborderowner.Admission, []byte, error)
}

type ResourceReport struct {
	Attestation dborderowner.ResourceAttestation
	Proof       []byte
}

type BindingRequest struct {
	Accepted  dborderowner.AcceptedOrder
	Resources dborderowner.Resources
	Binding   dborderowner.Binding
	Vault     vaultkv.Endpoint
}

type PublicationReport struct {
	Attestation dborderowner.PublicationAttestation
	Proof       []byte
	ValidUntil  time.Time
}

// EffectAuthority reconciles the exact accepted order under the provider's
// authority at the physical write boundary. Each call first recovers any
// prior attempt through a live point read. Unknown outcomes remain pending
// or unavailable until the provider can establish provenance and safety.
// A nil report with no error means work is pending. A report carries
// independently verifiable evidence from a completed physical observation.
type EffectAuthority interface {
	ReconcileResources(context.Context, dborderowner.AcceptedOrder) (*ResourceReport, error)
	ReconcileBinding(context.Context, BindingRequest) (*PublicationReport, error)
}

type Config struct {
	Scope        dborderowner.Scope
	ControllerID string
	// ControllerHomeAccountID enables the installed ordinary workload target
	// of an Environment in another Account. Scope retains the tenant Account.
	ControllerHomeAccountID string
	InstallationWorkload    InstallationWorkloadTarget
	ClusterID               string
	NamespaceUID            string
	Vault                   vaultkv.Endpoint
	EnvironmentScoped       bool
	Targets                 TargetReader
	Admission               AdmissionAuthority
	Registry                Registry
	Effects                 EffectAuthority
}

type Coordinator struct {
	config Config
	target orderTarget
}

// NewAdmittedOrderCoordinator selects the durable order model. An order's
// recorded admission remains the provider's intent across later assignments.
// The installed effect authority controls permission at each physical write.
func NewAdmittedOrderCoordinator(config Config) (*Coordinator, error) {
	if config.Admission == nil || config.Registry == nil || config.Effects == nil ||
		!jwsv1.ValidID(config.ClusterID) || !jwsv1.ValidJTI(config.NamespaceUID) ||
		config.Vault.AuthMode != vaultkv.AuthProtectedOAuth || config.Vault.Validate() != nil ||
		!publicationVaultMatches(config.Scope, config.Vault, config.EnvironmentScoped) {
		return nil, dborderowner.ErrInvalid
	}
	target, err := config.bindTarget()
	if err != nil {
		return nil, err
	}
	return &Coordinator{config: config, target: target}, nil
}

func (config Config) bindTarget() (orderTarget, error) {
	return bindOrderTarget(config.Targets, config.Scope, config.ControllerID, config.ControllerHomeAccountID, config.InstallationWorkload)
}

type Stage string

const (
	AcceptedStage        Stage = "accepted"
	ResourcesPinnedStage Stage = "resources_pinned"
	PublishedStage       Stage = "published"
)

// Result describes a durable registry milestone. Publication is private owner
// metadata. Database health and workload attachment have independent evidence.
type Result struct {
	Stage       Stage
	Publication *dborderowner.Publication
}

// Reconcile advances one authorized order. An ambiguous write ends this pass.
// The next pass reads the confirmed registry before it selects a phase.
func (c *Coordinator) Reconcile(ctx context.Context, requestID string) (Result, error) {
	order, err := c.findOrAdmit(ctx, requestID)
	if err != nil {
		return Result{}, err
	}
	return c.reconcileAccepted(ctx, order)
}

// AdmitOrder returns the durable admission for provider qualification. It
// verifies the current declaration and leaves effect execution to Reconcile.
func (c *Coordinator) AdmitOrder(ctx context.Context, requestID string) (dborderowner.AcceptedOrder, error) {
	order, err := c.findOrAdmit(ctx, requestID)
	return order.Accepted, err
}

func (c *Coordinator) findOrAdmit(ctx context.Context, requestID string) (dborderowner.Order, error) {
	source, err := c.target.readOrderSource(ctx, requestID)
	if err != nil {
		return dborderowner.Order{}, err
	}
	order, err := c.config.Registry.Find(ctx, source.Key)
	if ctx.Err() != nil {
		return dborderowner.Order{}, dborderowner.ErrUnavailable
	}
	if errors.Is(err, dborderowner.ErrNotFound) {
		saved, acceptErr := c.accept(ctx, source)
		order, err = dborderowner.Order{Accepted: saved}, acceptErr
	}
	if err != nil || ctx.Err() != nil {
		return dborderowner.Order{}, safeError(err)
	}
	if !matchesAccepted(source, order.Accepted) {
		return dborderowner.Order{}, dborderowner.ErrConflict
	}
	return order, nil
}

func (c *Coordinator) accept(ctx context.Context, source SourceOrder) (dborderowner.AcceptedOrder, error) {
	admission, proof, err := c.config.Admission.Admit(ctx, source)
	if err != nil || ctx.Err() != nil {
		return dborderowner.AcceptedOrder{}, safeError(err)
	}
	if !source.MatchesAdmission(admission) || len(proof) == 0 {
		return dborderowner.AcceptedOrder{}, dborderowner.ErrDenied
	}
	closing, err := c.target.readOrderSource(ctx, source.Key.RequestID)
	if err != nil {
		return dborderowner.AcceptedOrder{}, err
	}
	if closing != source {
		return dborderowner.AcceptedOrder{}, dborderowner.ErrConflict
	}
	saved, err := c.config.Registry.Accept(ctx, admission, proof)
	if err != nil || ctx.Err() != nil {
		return dborderowner.AcceptedOrder{}, safeError(err)
	}
	if saved.Admission != admission {
		return dborderowner.AcceptedOrder{}, dborderowner.ErrConflict
	}
	return saved, nil
}

func matchesAccepted(source SourceOrder, accepted dborderowner.AcceptedOrder) bool {
	a := accepted.Admission
	subject, validSubject := strings.CutPrefix(a.ControllerSubjectID, "service_account:")
	return a.Key == source.Key && a.Class == source.Class && validSubject && jwsv1.ValidID(subject) &&
		jwsv1.ValidJTI(a.AttemptID) && jwsv1.ValidJTI(a.DecisionID) &&
		!accepted.AcceptedAt.IsZero() && workloaddelivery.ValidMaterialDigest(accepted.EvidenceDigest) &&
		a.AssignmentGeneration > 0 && a.AssignmentGeneration <= source.AssignmentGeneration &&
		a.SpecRevision > 0 && a.SpecRevision <= source.SpecRevision && workloaddelivery.ValidMaterialDigest(a.SpecDigest) &&
		workloaddelivery.ValidMaterialDigest(a.ProtectedTargetsDigest) &&
		(a.AssignmentGeneration != source.AssignmentGeneration ||
			a.ControllerSubjectID == source.ControllerSubjectID && a.ProtectedTargetsDigest == source.ProtectedTargetsDigest) &&
		(a.SpecRevision != source.SpecRevision || a.SpecDigest == source.SpecDigest)
}

func (c *Coordinator) reconcileAccepted(ctx context.Context, order dborderowner.Order) (Result, error) {
	stage := resourceStage{
		registry: c.config.Registry, reconcile: c.config.Effects.ReconcileResources,
		clusterID: c.config.ClusterID, namespaceUID: c.config.NamespaceUID, vault: c.config.Vault, environmentScoped: c.config.EnvironmentScoped,
	}
	prepared, err := stage.advance(ctx, order)
	if err != nil {
		return Result{}, err
	}
	if prepared.publication != nil {
		return Result{Stage: PublishedStage, Publication: prepared.publication}, nil
	}
	if prepared.resources == nil {
		return Result{Stage: AcceptedStage}, nil
	}
	return c.publishBinding(ctx, order.Accepted, *prepared.resources, prepared.binding)
}

type resourceStage struct {
	registry          resourceRegistry
	reconcile         func(context.Context, dborderowner.AcceptedOrder) (*ResourceReport, error)
	clusterID         string
	namespaceUID      string
	vault             vaultkv.Endpoint
	environmentScoped bool
}

type preparedOrder struct {
	binding     dborderowner.Binding
	resources   *dborderowner.Resources
	publication *dborderowner.Publication
}

func (s resourceStage) advance(ctx context.Context, order dborderowner.Order) (preparedOrder, error) {
	binding, err := s.registry.ExpectedBinding(order.Accepted.Key)
	if err != nil || ctx.Err() != nil {
		return preparedOrder{}, safeError(err)
	}
	if !jwsv1.ValidID(binding.SourceID) || binding.LogicalVersion != "initial" || binding.Reference.Version != "1" ||
		!binding.Reference.Valid() || !strings.HasPrefix(binding.Reference.Path, s.vault.KVMount+"/data/") {
		return preparedOrder{}, dborderowner.ErrConflict
	}
	prepared := preparedOrder{binding: binding, resources: order.Resources}
	if prepared.resources != nil {
		if !s.validResources(*prepared.resources) || !workloaddelivery.ValidMaterialDigest(order.ResourceEvidenceDigest) {
			return preparedOrder{}, dborderowner.ErrConflict
		}
	} else if order.Publication != nil || order.ResourceEvidenceDigest != "" {
		return preparedOrder{}, dborderowner.ErrConflict
	}
	if order.Publication != nil {
		verified, err := verifiedPublication(order.Accepted, *prepared.resources, binding, s.vault, s.environmentScoped, *order.Publication)
		if err != nil {
			return preparedOrder{}, err
		}
		prepared.publication = verified.Publication
	}
	if prepared.resources == nil {
		prepared.resources, err = s.pin(ctx, order.Accepted)
		if err != nil {
			return preparedOrder{}, err
		}
	}
	return prepared, nil
}

func (s resourceStage) pin(ctx context.Context, accepted dborderowner.AcceptedOrder) (*dborderowner.Resources, error) {
	if ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	report, err := s.reconcile(ctx, accepted)
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
	}
	if report == nil {
		return nil, nil
	}
	fact := report.Attestation
	if fact.Key != accepted.Key || fact.AttemptID != accepted.AttemptID || !s.validResources(fact.Resources) || len(report.Proof) == 0 {
		return nil, dborderowner.ErrDenied
	}
	pinned, err := s.registry.PinResources(ctx, accepted.Key, accepted.AttemptID, fact.Resources, report.Proof)
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
	}
	if pinned != fact.Resources {
		return nil, dborderowner.ErrConflict
	}
	return &pinned, nil
}

func (c *Coordinator) publishBinding(ctx context.Context, accepted dborderowner.AcceptedOrder, resources dborderowner.Resources,
	binding dborderowner.Binding,
) (Result, error) {
	if ctx.Err() != nil {
		return Result{}, dborderowner.ErrUnavailable
	}
	vault := c.config.Vault
	report, err := c.config.Effects.ReconcileBinding(ctx, BindingRequest{Accepted: accepted, Resources: resources, Binding: binding, Vault: vault})
	if err != nil || ctx.Err() != nil {
		return Result{}, safeError(err)
	}
	if report == nil {
		return Result{Stage: ResourcesPinnedStage}, nil
	}
	pin := report.Attestation.Enrollment
	want := dborderowner.PublicationAttestation{ResourceAttestation: dborderowner.ResourceAttestation{
		Key: accepted.Key, AttemptID: accepted.AttemptID, Resources: resources,
	}, Binding: binding, Vault: vault, Enrollment: pin}
	if report.Attestation != want || len(report.Proof) == 0 || !validPublicationEnrollment(accepted.Key.Scope, vault, c.config.EnvironmentScoped, pin) {
		return Result{}, dborderowner.ErrDenied
	}
	if c.config.EnvironmentScoped {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, report.ValidUntil)
		defer cancel()
		if ctx.Err() != nil {
			return Result{}, dborderowner.ErrUnavailable
		}
	}
	published, err := c.config.Registry.Publish(ctx, accepted.Key, accepted.AttemptID, resources, binding, report.Proof)
	if err != nil || ctx.Err() != nil {
		return Result{}, safeError(err)
	}
	if published.Enrollment != pin {
		return Result{}, dborderowner.ErrConflict
	}
	return verifiedPublication(accepted, resources, binding, vault, c.config.EnvironmentScoped, published)
}

func (s resourceStage) validResources(r dborderowner.Resources) bool {
	return matchesScopedResources(s.clusterID, s.namespaceUID, r)
}

func verifiedPublication(order dborderowner.AcceptedOrder, resources dborderowner.Resources, binding dborderowner.Binding,
	vault vaultkv.Endpoint, scoped bool, published dborderowner.Publication,
) (Result, error) {
	if published.Key != order.Key || published.AttemptID != order.AttemptID || published.Resources != resources ||
		published.Binding != binding || published.Vault != vault || published.SourceRevision != "1" || published.PublishedAt.IsZero() ||
		published.PublishedAt.Before(order.AcceptedAt) || !workloaddelivery.ValidMaterialDigest(published.SourceDigest) ||
		!workloaddelivery.ValidMaterialDigest(published.EvidenceDigest) || !validPublicationEnrollment(order.Key.Scope, vault, scoped, published.Enrollment) {
		return Result{}, dborderowner.ErrConflict
	}
	return Result{Stage: PublishedStage, Publication: &published}, nil
}

func validPublicationEnrollment(scope dborderowner.Scope, vault vaultkv.Endpoint, scoped bool, pin databaseidentity.OpenBaoEnrollment) bool {
	if !scoped {
		return pin == (databaseidentity.OpenBaoEnrollment{})
	}
	return pin.Valid() && publicationVaultMatches(scope, vault, true)
}

func publicationVaultMatches(scope dborderowner.Scope, vault vaultkv.Endpoint, scoped bool) bool {
	if !scoped {
		return true
	}
	a := scope.Address
	namespace := databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	return namespace != "" && vault.Namespace == namespace
}

func safeError(err error) error {
	for _, public := range []error{dborderowner.ErrDenied, dborderowner.ErrConflict, dborderowner.ErrNotFound, dborderowner.ErrInvalid} {
		if errors.Is(err, public) {
			return public
		}
	}
	return dborderowner.ErrUnavailable
}
