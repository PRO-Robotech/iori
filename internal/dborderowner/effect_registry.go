// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// NativeEffectAttestation joins the provider's current read-back to the
// receipts for the exact physical requests. Publication is zero until the
// provider verifies the OpenBao CAS0 write and the exact version-1 read-back.
type NativeEffectAttestation struct {
	Resources   ResourceAttestation
	Publication PublicationAttestation
	Effects     [5]AppliedEffect
}

type AppliedEffect struct {
	Dispatch   EffectDispatch
	Resolution EffectResolution
}

// VerifyEffectCorrelation matches native evidence to every populated receipt,
// including the original request correlation and current pinned UID or KV
// version. A matching object name or stored value alone establishes neither.
type VerifyEffectCorrelation func(context.Context, NativeEffectAttestation, []byte) (ProofVerification, error)

// EffectRegistry is the writable registry used by the external coordinator.
// A metadata reader can open a Store without obtaining this writer.
type EffectRegistry struct {
	fence  *EffectFence
	verify VerifyEffectCorrelation
}

func NewEffectRegistry(fence *EffectFence, verify VerifyEffectCorrelation) (*EffectRegistry, error) {
	if fence == nil || fence.store == nil || verify == nil {
		return nil, ErrInvalid
	}
	return &EffectRegistry{fence: fence, verify: verify}, nil
}

func (r *EffectRegistry) Find(ctx context.Context, key Key) (Order, error) {
	return r.fence.store.Find(ctx, key)
}

func (r *EffectRegistry) Accept(ctx context.Context, admission Admission, proof []byte) (AcceptedOrder, error) {
	return r.fence.store.Accept(ctx, admission, proof)
}

func (r *EffectRegistry) ExpectedBinding(key Key) (Binding, error) {
	return r.fence.store.ExpectedBinding(key)
}

// ReadAppliedEffects gives the native evidence signer one WAL-confirmed
// receipt set for the exact admitted order. A resource snapshot contains the
// four CNPG receipts and leaves the binding entry empty. A publication
// snapshot also requires the applied OpenBao outcome.
func (r *EffectRegistry) ReadAppliedEffects(ctx context.Context, order EffectOrder, includeBinding bool) ([5]AppliedEffect, error) {
	if err := r.fence.authorize(order); err != nil {
		return [5]AppliedEffect{}, err
	}
	applied, err := r.readAppliedEffects(ctx, order.Key, order.AttemptID, order.DecisionID, includeBinding)
	return applied.effects, err
}

// ReadAppliedPublication returns the applied receipts and the dispatch's
// original OpenBao enrollment in one WAL-confirmed snapshot. The signer must
// compare the enrollment to its current native read before signing.
func (r *EffectRegistry) ReadAppliedPublication(ctx context.Context, order EffectOrder) ([5]AppliedEffect, databaseidentity.OpenBaoEnrollment, error) {
	if err := r.fence.authorize(order); err != nil {
		return [5]AppliedEffect{}, databaseidentity.OpenBaoEnrollment{}, err
	}
	applied, err := r.readAppliedEffects(ctx, order.Key, order.AttemptID, order.DecisionID, true)
	return applied.effects, applied.enrollment, err
}

type appliedEffectEvidence struct {
	effects    [5]AppliedEffect
	enrollment databaseidentity.OpenBaoEnrollment
}

func (r *EffectRegistry) readAppliedEffects(ctx context.Context, key Key, attemptID, decisionID string, includeBinding bool) (appliedEffectEvidence, error) {
	s := r.fence.store
	return transact(ctx, s, pgx.ReadOnly, func(tx pgx.Tx) (appliedEffectEvidence, error) {
		accepted, err := matchingAdmission(ctx, tx, key, attemptID)
		if err != nil {
			return appliedEffectEvidence{}, err
		}
		if decisionID != "" && accepted.DecisionID != decisionID {
			return appliedEffectEvidence{}, ErrDenied
		}
		return s.appliedEffectEvidence(ctx, tx, *accepted, includeBinding)
	})
}

func (s *Store) appliedEffectEvidence(ctx context.Context, tx pgx.Tx, order AcceptedOrder, includeBinding bool) (appliedEffectEvidence, error) {
	effects, err := appliedOrderEffects(ctx, tx, order, includeBinding)
	if err != nil {
		return appliedEffectEvidence{}, err
	}
	result := appliedEffectEvidence{effects: effects}
	if !includeBinding || !s.config.EnvironmentScoped {
		return result, nil
	}
	binding := effects[len(effects)-1].Dispatch
	frozen, err := readFrozenEffectPlan(ctx, tx, order)
	if err != nil {
		return appliedEffectEvidence{}, err
	}
	issuance, err := s.readBindingIssuance(ctx, tx, order, frozen, binding.RequestID)
	if err != nil || !issuance.matches(binding.Permit, binding.ProofDigest) || !issuance.usableAt(binding.ConsumedAt) {
		return appliedEffectEvidence{}, ErrUnavailable
	}
	result.enrollment = issuance.Enrollment
	return result, nil
}

func (r *EffectRegistry) PinResources(ctx context.Context, key Key, attemptID string, resources Resources, proof []byte) (Resources, error) {
	observation := ResourceAttestation{Key: key, AttemptID: attemptID, Resources: resources}
	guard, err := r.verifyApplied(ctx, NativeEffectAttestation{Resources: observation}, proof)
	if err != nil {
		return Resources{}, err
	}
	return r.fence.store.pinResources(ctx, observation, proof, guard)
}

func (r *EffectRegistry) Publish(ctx context.Context, key Key, attemptID string, resources Resources, binding Binding, proof []byte) (Publication, error) {
	observation := ResourceAttestation{Key: key, AttemptID: attemptID, Resources: resources}
	config := r.fence.store.config
	if binding != config.expectedBinding(key) {
		return Publication{}, ErrInvalid
	}
	publication := PublicationAttestation{ResourceAttestation: observation, Binding: binding, Vault: config.Vault}
	guard, err := r.verifyApplied(ctx, NativeEffectAttestation{Resources: observation, Publication: publication}, proof)
	if err != nil {
		return Publication{}, err
	}
	publication.Enrollment = guard.enrollment
	return r.fence.store.publish(ctx, publication, proof, guard)
}

func (r *EffectRegistry) verifyApplied(ctx context.Context, fact NativeEffectAttestation, proof []byte) (orderWriteGuard, error) {
	registry := r.fence.store
	key, attemptID, resources := fact.Resources.Key, fact.Resources.AttemptID, fact.Resources.Resources
	if err := registry.authorize(key); err != nil {
		return orderWriteGuard{}, err
	}
	if !jwsv1.ValidJTI(attemptID) || !resources.valid() {
		return orderWriteGuard{}, ErrInvalid
	}
	if resources.ClusterID != registry.config.ClusterID || resources.NamespaceUID != registry.config.NamespaceUID {
		return orderWriteGuard{}, ErrDenied
	}
	includeBinding := fact.Publication != (PublicationAttestation{})
	applied, err := r.readAppliedEffects(ctx, key, attemptID, "", includeBinding)
	if err != nil {
		return orderWriteGuard{}, err
	}
	fact.Effects = applied.effects
	fact.Publication.Enrollment = applied.enrollment
	_, deadline, err := verifyMutationEvidence(ctx, proof, func(evidence []byte) (ProofVerification, error) {
		return r.verify(ctx, fact, evidence)
	})
	if err != nil {
		return orderWriteGuard{}, err
	}
	check := func(ctx context.Context, tx pgx.Tx, accepted AcceptedOrder) error {
		order := EffectOrder{Key: accepted.Key, AttemptID: accepted.AttemptID, DecisionID: accepted.DecisionID}
		locked, err := lockEffectOrder(ctx, tx, order)
		if err != nil {
			return err
		}
		current, err := registry.appliedEffectEvidence(ctx, tx, locked, includeBinding)
		if err != nil {
			return err
		}
		if current != applied {
			return ErrConflict
		}
		_, _, providerPlan, err := r.fence.currentEffectPlan(ctx, order)
		if err != nil {
			return err
		}
		if providerPlan != current.effects[0].Dispatch.Permit.Intent.ProviderPlanDigest {
			return ErrDenied
		}
		return nil
	}
	return orderWriteGuard{validUntil: deadline, check: check, enrollment: applied.enrollment}, nil
}

func appliedOrderEffects(ctx context.Context, tx pgx.Tx, order AcceptedOrder, includeBinding bool) ([5]AppliedEffect, error) {
	var applied [5]AppliedEffect
	closed, err := effectClosedAt(ctx, tx, order)
	if err != nil {
		return applied, err
	}
	if !closed.IsZero() {
		return applied, ErrDenied
	}
	operations := [...]EffectOperation{CreateCluster, CreateDatabase, CreateMigrationRole, CreateRuntimeRole, CreateBinding}
	count := len(operations)
	if !includeBinding {
		count--
	}
	for index, operation := range operations[:count] {
		dispatch, err := readEffectDispatch(ctx, tx, order, operation)
		if err != nil {
			return applied, err
		}
		resolution, err := readEffectResolution(ctx, tx, order, dispatch)
		if err != nil {
			return applied, err
		}
		if resolution == nil {
			return applied, ErrNotFound
		}
		if resolution.Outcome.Disposition != EffectApplied {
			return applied, ErrDenied
		}
		applied[index] = AppliedEffect{Dispatch: dispatch, Resolution: *resolution}
	}
	return applied, nil
}
