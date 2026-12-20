// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	cnpgClusterIndex = iota
	cnpgDatabaseIndex
	cnpgMigrationIndex
	cnpgRuntimeIndex
	cnpgResourceCount
)

// This order also selects the slots required by EffectRegistry. The execution
// order follows the dependency of the Database on the Cluster and SQL roles.
var cnpgRegistryOrder = [cnpgResourceCount]dborderowner.EffectOperation{
	dborderowner.CreateCluster, dborderowner.CreateDatabase, dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole,
}
var cnpgExecutionOrder = [...]int{cnpgClusterIndex, cnpgMigrationIndex, cnpgRuntimeIndex, cnpgDatabaseIndex}

// CNPGCreateObject is the trusted renderer's exact, defaulted submission for
// one frozen operation. The reconciler independently checks all four against
// the installed create-plan resolver and the owner journal before using them.
type CNPGCreateObject struct {
	Operation dborderowner.EffectOperation
	Target    CreateTarget
	Object    []byte
}

type ResolveCNPGCreateObjects func(context.Context, dborderowner.EffectOrder) ([]CNPGCreateObject, error)
type SignCNPGOutcome func(context.Context, CNPGCreateObservation) ([]byte, error)
type SignCNPGResources func(context.Context, CNPGResourceEvidence) ([]byte, error)

// CNPGResourceEvidence is the live evidence offered to the enrolled resource
// signer. The observations are ordered Cluster, Database, MigrationRole, and
// RuntimeRole, matching Attestation.Effects. No OpenBao effect is populated.
type CNPGResourceEvidence struct {
	Attestation  dborderowner.NativeEffectAttestation
	Observations [cnpgResourceCount]CNPGCreateObservation
}

// CNPGReconcilerConfig joins already enrolled authorities. The reconciler
// binds the writer's reservation and observer's dispatch read to Journal.
// The two signer ports must issue authoritative evidence, which the effect
// fence and resource registry verify independently before persisting it.
type CNPGReconcilerConfig struct {
	Writer         *CNPGCreateClient
	Observer       *CNPGCreateObserver
	Journal        *dborderowner.EffectFence
	ResolveObjects ResolveCNPGCreateObjects
	// PrepareQualification installs the independently verified plan evidence
	// for an accepted order that has no frozen plan yet.
	PrepareQualification func(context.Context, dborderowner.EffectOrder) error
	SignOutcome          SignCNPGOutcome
	SignResources        SignCNPGResources
}

type cnpgReconcileJournal interface {
	FreezePlan(context.Context, dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error)
	FindFrozenPlan(context.Context, dborderowner.EffectOrder) (dborderowner.FrozenEffectPlan, error)
	Find(context.Context, dborderowner.EffectOrder, dborderowner.EffectOperation) (dborderowner.EffectRecord, error)
	FindCNPGCreateAttempt(context.Context, dborderowner.EffectOrder, dborderowner.EffectOperation) (dborderowner.CNPGCreateAttempt, error)
	Resolve(context.Context, dborderowner.EffectOutcome, []byte) (dborderowner.EffectResolution, error)
}

type CNPGReconciler struct {
	journal              cnpgReconcileJournal
	namespace            NamespaceTarget
	writer               WriterIdentity
	resolvePlan          ResolveCreatePlan
	resolveObjects       ResolveCNPGCreateObjects
	prepareQualification func(context.Context, dborderowner.EffectOrder) error
	create               func(context.Context, dborderowner.EffectOrder, CreateTarget, dborderowner.EffectOperation, []byte) error
	observe              func(context.Context, CreateTarget, dborderowner.EffectOrder, dborderowner.EffectOperation) (CNPGCreateObservation, error)
	signOutcome          SignCNPGOutcome
	signResources        SignCNPGResources
}

func NewCNPGReconciler(cfg CNPGReconcilerConfig) (*CNPGReconciler, error) {
	if cfg.Writer == nil || cfg.Writer.client == nil || cfg.Observer == nil || cfg.Observer.cfg.ReadAudit == nil || cfg.Journal == nil ||
		cfg.ResolveObjects == nil || cfg.SignOutcome == nil || cfg.SignResources == nil {
		return nil, dborderowner.ErrInvalid
	}
	writer, observer := *cfg.Writer, *cfg.Observer
	if writer.cfg.Namespace != observer.cfg.Namespace || writer.cfg.Writer != observer.cfg.Writer {
		return nil, dborderowner.ErrDenied
	}
	writer.cfg.Reserve = cfg.Journal.ReserveCNPGCreate
	observer.cfg.ReadDispatch = cfg.Journal.Find
	return &CNPGReconciler{journal: cfg.Journal, namespace: writer.cfg.Namespace, writer: writer.cfg.Writer,
		resolvePlan: writer.cfg.ResolvePlan, resolveObjects: cfg.ResolveObjects, create: writer.Create, observe: observer.ObserveApplied,
		prepareQualification: cfg.PrepareQualification,
		signOutcome:          cfg.SignOutcome, signResources: cfg.SignResources}, nil
}

type cnpgReconcileObject struct {
	CNPGCreateObject
	intent dborderowner.EffectIntent
}

// Reconcile returns a resource attestation only after every outcome is WAL
// confirmed and each UID is independently reobserved. A nil attestation with
// no error is pending. An unspent active reservation always blocks another
// send. Only a separate, WAL-confirmed retirement can reopen that operation.
func (r *CNPGReconciler) Reconcile(ctx context.Context, accepted dborderowner.AcceptedOrder) (*dborderowner.ResourceAttestation, []byte, error) {
	order := dborderowner.EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID}
	if r == nil || r.journal == nil || order.Key.Scope != r.namespace.Scope || !dnsLabel.MatchString(order.Key.RequestID) ||
		!jwsv1.ValidJTI(order.AttemptID) || !jwsv1.ValidJTI(order.DecisionID) {
		return nil, nil, dborderowner.ErrInvalid
	}
	objects, err := r.approvedObjects(ctx, order)
	if err != nil {
		return nil, nil, err
	}
	var evidence CNPGResourceEvidence
	for _, index := range cnpgExecutionOrder {
		record, err := r.reconcileOperation(ctx, objects[index])
		if err != nil || record == nil {
			return nil, nil, err
		}
		evidence.Attestation.Effects[index], evidence.Observations[index] = record.effect, record.observation
	}

	// Recheck all objects after the last CREATE and resolution. An early
	// observation may no longer be current by the time all four have applied.
	var seenUIDs = map[string]bool{r.namespace.NamespaceUID: true}
	var seenAudits = make(map[string]bool, cnpgResourceCount)
	for index, object := range objects {
		live, err := r.observe(ctx, object.Target, order, object.Operation)
		if err != nil || ctx.Err() != nil || live != evidence.Observations[index] || seenUIDs[live.ObjectUID] || seenAudits[live.AuditID] {
			return nil, nil, ErrUnresolvedCNPGCreate
		}
		seenUIDs[live.ObjectUID], seenAudits[live.AuditID] = true, true
	}
	fact := dborderowner.ResourceAttestation{Key: order.Key, AttemptID: order.AttemptID,
		Resources: dborderowner.Resources{ClusterID: r.namespace.ClusterID, NamespaceUID: r.namespace.NamespaceUID,
			DatabaseClusterUID: evidence.Observations[cnpgClusterIndex].ObjectUID, DatabaseUID: evidence.Observations[cnpgDatabaseIndex].ObjectUID,
			RuntimeRoleUID: evidence.Observations[cnpgRuntimeIndex].ObjectUID}}
	evidence.Attestation.Resources = fact
	proof, err := r.signResources(ctx, evidence)
	if err != nil || len(proof) == 0 || len(proof) > maxProofSize || ctx.Err() != nil {
		return nil, nil, bindingPortError(err)
	}
	return &fact, bytes.Clone(proof), nil
}

func (r *CNPGReconciler) approvedObjects(ctx context.Context, order dborderowner.EffectOrder) ([cnpgResourceCount]cnpgReconcileObject, error) {
	var result [cnpgResourceCount]cnpgReconcileObject
	if ctx.Err() != nil {
		return result, dborderowner.ErrUnavailable
	}
	frozen, err := r.journal.FindFrozenPlan(ctx, order)
	if errors.Is(err, dborderowner.ErrNotFound) && ctx.Err() == nil {
		if r.prepareQualification != nil {
			if err := r.prepareQualification(ctx, order); err != nil || ctx.Err() != nil {
				return result, bindingPortError(err)
			}
		}
		frozen, err = r.journal.FreezePlan(ctx, order)
	}
	if err != nil || ctx.Err() != nil {
		return result, bindingPortError(err)
	}
	if digest, err := dborderowner.CanonicalEffectPlanDigest(frozen.Plan); err != nil || frozen.Plan.Order != order ||
		frozen.Digest != digest || frozen.FrozenAt.IsZero() {
		return result, dborderowner.ErrDenied
	}
	submissions, err := r.resolveObjects(ctx, order)
	if err != nil || ctx.Err() != nil {
		return result, bindingPortError(err)
	}
	if len(submissions) != cnpgResourceCount {
		return result, dborderowner.ErrDenied
	}
	seenTargets := make(map[CreateTarget]bool, cnpgResourceCount)
	for _, object := range submissions {
		index := slices.Index(cnpgRegistryOrder[:], object.Operation)
		if index < 0 || result[index].Operation != "" || object.Target.NamespaceTarget != r.namespace || seenTargets[object.Target] ||
			!objectName(object.Target.Name) || object.Target.Resource == "" || cnpgResource(object.Target.Kind) != object.Target.Resource ||
			!allowsOperation(object.Target.Kind, object.Operation) || len(object.Object) > maxReviewSize {
			return result, dborderowner.ErrDenied
		}
		object.Object = bytes.Clone(object.Object)
		body, ok := cnpgCreateSubmissionDigest(object.Target, object.Object)
		if !ok {
			return result, dborderowner.ErrDenied
		}
		plan, err := r.resolvePlan(ctx, object.Target, r.writer)
		if err != nil || ctx.Err() != nil {
			return result, bindingPortError(err)
		}
		if plan.Order != order || plan.Operation != object.Operation || plan.ProviderPlanDigest != frozen.Digest ||
			!matchesPlan(object.Target, r.writer, body, plan) || !slices.Contains(frozen.Plan.Operations, dborderowner.EffectDescriptor{
			Operation: object.Operation, TargetDigest: plan.TargetDigest, PlanDigest: plan.PlanDigest,
			Principal: plan.Writer.Username, PrincipalUID: plan.Writer.UID,
		}) {
			return result, dborderowner.ErrDenied
		}
		result[index] = cnpgReconcileObject{CNPGCreateObject: object, intent: plan.intent()}
		seenTargets[object.Target] = true
	}
	return result, nil
}

type cnpgReconciledOperation struct {
	effect      dborderowner.AppliedEffect
	observation CNPGCreateObservation
}

func (r *CNPGReconciler) reconcileOperation(ctx context.Context, object cnpgReconcileObject) (*cnpgReconciledOperation, error) {
	if ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	order := object.intent.Order
	record, err := r.journal.Find(ctx, order, object.Operation)
	if errors.Is(err, dborderowner.ErrNotFound) && ctx.Err() == nil {
		ready, sendErr := r.maySend(ctx, object)
		if sendErr != nil || !ready {
			return nil, sendErr
		}
		err = r.create(ctx, order, object.Target, object.Operation, object.Object)
		if err != nil && !errors.Is(err, ErrUnconfirmedCNPGCreate) && !errors.Is(err, dborderowner.ErrConflict) {
			return nil, bindingPortError(err)
		}
		// The write response is not the admission record. Even an uncertain
		// response can be recovered immediately when the journal has a spend.
		record, err = r.journal.Find(ctx, order, object.Operation)
		if errors.Is(err, dborderowner.ErrNotFound) && ctx.Err() == nil {
			return nil, nil
		}
	}
	if err != nil || ctx.Err() != nil {
		return nil, bindingPortError(err)
	}
	if record.Dispatch.Permit.Intent != object.intent || !jwsv1.ValidJTI(record.Dispatch.Permit.CNPGAttemptID) ||
		!jwsv1.ValidJTI(record.Dispatch.Permit.ID) || !jwsv1.ValidJTI(record.Dispatch.RequestID) ||
		record.Dispatch.Permit.RequestID != record.Dispatch.RequestID || record.Dispatch.ConsumedAt.IsZero() {
		return nil, dborderowner.ErrDenied
	}
	if record.Resolution != nil && record.Resolution.Outcome.Disposition != dborderowner.EffectApplied {
		return nil, dborderowner.ErrDenied
	}
	observation, err := r.observe(ctx, object.Target, order, object.Operation)
	outcome := observation.Outcome
	if err != nil || ctx.Err() != nil || outcome.Intent != object.intent || outcome.PermitID != record.Dispatch.Permit.ID ||
		outcome.RequestID != record.Dispatch.RequestID || outcome.Disposition != dborderowner.EffectApplied ||
		!workloaddelivery.ValidMaterialDigest(outcome.NativeDigest) || !jwsv1.ValidJTI(observation.ObjectUID) ||
		!jwsv1.ValidJTI(observation.AuditID) || observation.AuditID == outcome.RequestID || observation.CompletedAt.IsZero() {
		return nil, ErrUnresolvedCNPGCreate
	}
	resolution := record.Resolution
	if resolution == nil {
		proof, err := r.signOutcome(ctx, observation)
		if err != nil || len(proof) == 0 || len(proof) > maxProofSize || ctx.Err() != nil {
			return nil, bindingPortError(err)
		}
		resolved, err := r.journal.Resolve(ctx, outcome, proof)
		if err != nil || ctx.Err() != nil {
			return nil, bindingPortError(err)
		}
		resolution = &resolved
	}
	if resolution.Outcome != outcome || resolution.ResolvedAt.IsZero() || !workloaddelivery.ValidMaterialDigest(resolution.ProofDigest) {
		return nil, ErrUnresolvedCNPGCreate
	}
	return &cnpgReconciledOperation{effect: dborderowner.AppliedEffect{Dispatch: record.Dispatch, Resolution: *resolution}, observation: observation}, nil
}

func (r *CNPGReconciler) maySend(ctx context.Context, object cnpgReconcileObject) (bool, error) {
	attempt, err := r.journal.FindCNPGCreateAttempt(ctx, object.intent.Order, object.Operation)
	if ctx.Err() != nil {
		return false, dborderowner.ErrUnavailable
	}
	if errors.Is(err, dborderowner.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, bindingPortError(err)
	}
	if attempt.Intent != object.intent || !jwsv1.ValidJTI(attempt.CNPGAttemptID) || attempt.ReservedAt.IsZero() ||
		(!attempt.RetiredAt.IsZero() && attempt.RetiredAt.Before(attempt.ReservedAt)) {
		return false, dborderowner.ErrDenied
	}
	return !attempt.RetiredAt.IsZero(), nil
}
