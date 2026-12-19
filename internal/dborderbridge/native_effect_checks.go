// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

type nativeEffectChecks struct {
	lifetime  context.Context
	namespace dbordereffect.NamespaceTarget
	vault     vaultkv.Endpoint

	guard           func(context.Context) (time.Time, error)
	findOrder       func(context.Context, dborderowner.Key) (dborderowner.Order, error)
	readSource      func(context.Context, string) (SourceOrder, error)
	pending         func(context.Context, dborderowner.EffectRequest) error
	expectedBinding func(dborderowner.Key) (dborderowner.Binding, error)
	resolveObjects  func(context.Context, dborderowner.EffectOrder) ([]dbordereffect.CNPGCreateObject, error)
	readApplied     func(context.Context, dborderowner.EffectOrder, bool) ([5]dborderowner.AppliedEffect, databaseidentity.OpenBaoEnrollment, error)
	observeCNPG     func(context.Context, dbordereffect.CreateTarget, dborderowner.EffectOrder, dborderowner.EffectOperation) (dbordereffect.CNPGCreateObservation, error)
	observeBinding  func(context.Context, dborderowner.EffectOrder) (dbordereffect.OpenBaoBindingObservation, error)
	bindingMaterial func(context.Context, dbordereffect.OpenBaoBindingClaim) (dbordereffect.CNPGMaterialSourceProof, error)
}

func (c *nativeEffectChecks) bindCNPG(ports *nativeCNPGPorts, plan *NativePlan) {
	c.findOrder = ports.registry.Find
	c.readSource = ports.target.readOrderSource
	c.pending = ports.fence.ConfirmPermitRequest
	c.expectedBinding = ports.registry.ExpectedBinding
	c.resolveObjects = plan.ResolveObjects
	c.observeCNPG = ports.observer.ObserveApplied
	c.readApplied = func(ctx context.Context, order dborderowner.EffectOrder, publication bool,
	) ([5]dborderowner.AppliedEffect, databaseidentity.OpenBaoEnrollment, error) {
		if publication {
			return ports.effectsRegistry.ReadAppliedPublication(ctx, order)
		}
		receipts, err := ports.effectsRegistry.ReadAppliedEffects(ctx, order, false)
		return receipts, databaseidentity.OpenBaoEnrollment{}, err
	}
}

func bindNativeEffectChecks(admission dborderproof.Check[dborderowner.Admission], closeCheck dborderproof.Check[dborderowner.EffectOrder],
	c *nativeEffectChecks,
) dborderproof.Checks {
	return dborderproof.Checks{Admission: admission, Close: closeCheck,
		Permit:      boundEffectCheck(c.lifetime, c.confirmPermit),
		Outcome:     boundEffectCheck(c.lifetime, c.confirmOutcome),
		Resources:   boundEffectCheck(c.lifetime, c.confirmResources),
		Publication: boundEffectCheck(c.lifetime, c.confirmPublication),
		Correlation: boundEffectCheck(c.lifetime, c.confirmCorrelation)}
}

func boundEffectCheck[T any](lifetime context.Context, confirm func(context.Context, T) (time.Time, error)) dborderproof.Check[T] {
	return func(ctx context.Context, fact T) (bool, time.Time, error) {
		if ctx == nil || ctx.Err() != nil || lifetime.Err() != nil {
			return false, time.Time{}, dborderowner.ErrUnavailable
		}
		until, _ := lifetime.Deadline()
		ctx, cancel := context.WithDeadline(ctx, until)
		stop := context.AfterFunc(lifetime, cancel)
		defer stop()
		defer cancel()
		actual, err := confirm(ctx, fact)
		if ctx.Err() != nil || lifetime.Err() != nil {
			return false, time.Time{}, dborderowner.ErrUnavailable
		}
		switch {
		case errors.Is(err, dborderowner.ErrDenied), errors.Is(err, dborderowner.ErrConflict), errors.Is(err, dborderowner.ErrNotFound):
			return false, time.Time{}, nil
		case err != nil:
			return false, time.Time{}, err
		}
		// The owning assignment caps the use of a freshly confirmed fact.
		// A native lease or the proof's own context can shorten that bound.
		deadline, _ := ctx.Deadline()
		if !actual.IsZero() {
			deadline = minDeadline(deadline, actual)
		}
		if !time.Now().Before(deadline) {
			return false, time.Time{}, dborderowner.ErrUnavailable
		}
		return true, deadline, nil
	}
}

func (c *nativeEffectChecks) currentOrder(ctx context.Context, key dborderowner.Key, attemptID, decisionID string) (dborderowner.Order, error) {
	var empty dborderowner.Order
	if key.Scope != c.namespace.Scope {
		return empty, dborderowner.ErrDenied
	}
	order, err := c.findOrder(ctx, key)
	if err != nil {
		return empty, err
	}
	accepted := order.Accepted
	if accepted.Key != key || accepted.AttemptID != attemptID || (decisionID != "" && accepted.DecisionID != decisionID) {
		return empty, dborderowner.ErrDenied
	}
	source, err := c.readSource(ctx, key.RequestID)
	if err != nil {
		return empty, err
	}
	if !matchesAccepted(source, accepted) {
		return empty, dborderowner.ErrDenied
	}
	return order, nil
}

func (c *nativeEffectChecks) confirmPermit(ctx context.Context, permit dborderowner.EffectPermit) (time.Time, error) {
	intent := permit.Intent
	order := intent.Order
	if _, err := c.currentOrder(ctx, order.Key, order.AttemptID, order.DecisionID); err != nil {
		return time.Time{}, err
	}
	request := dborderowner.EffectRequest{Intent: intent, RequestID: permit.RequestID, CNPGAttemptID: permit.CNPGAttemptID}
	if err := c.pending(ctx, request); err != nil {
		return time.Time{}, err
	}
	if intent.Operation != dborderowner.CreateBinding {
		return c.guard(ctx)
	}
	binding, err := c.expectedBinding(order.Key)
	if err != nil {
		return time.Time{}, err
	}
	material, err := c.bindingMaterial(ctx, dbordereffect.OpenBaoBindingClaim{
		Target: dbordereffect.OpenBaoBindingTarget{Vault: c.vault, Binding: binding}, Request: request,
	})
	if err != nil {
		return time.Time{}, err
	}
	if material.ValidUntil.IsZero() {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return material.ValidUntil, nil
}

func (c *nativeEffectChecks) confirmOutcome(ctx context.Context, outcome dborderowner.EffectOutcome) (time.Time, error) {
	order, operation := outcome.Intent.Order, outcome.Intent.Operation
	if _, err := c.currentOrder(ctx, order.Key, order.AttemptID, order.DecisionID); err != nil {
		return time.Time{}, err
	}
	if operation == dborderowner.CreateBinding {
		binding, err := c.observeBinding(ctx, order)
		if err != nil {
			return time.Time{}, err
		}
		if binding.Outcome != outcome || binding.Version != "1" || !binding.Enrollment.Valid() || binding.ValidUntil.IsZero() {
			return time.Time{}, dborderowner.ErrDenied
		}
		return binding.ValidUntil, nil
	}
	objects, err := c.resolveObjects(ctx, order)
	if err != nil {
		return time.Time{}, err
	}
	observation, err := c.cnpgOutcome(ctx, order, operation, objects)
	if err != nil {
		return time.Time{}, err
	}
	if observation.Outcome != outcome {
		return time.Time{}, dborderowner.ErrDenied
	}
	return time.Time{}, nil
}

func (c *nativeEffectChecks) confirmResources(ctx context.Context, fact dborderowner.ResourceAttestation) (time.Time, error) {
	order, err := c.currentOrder(ctx, fact.Key, fact.AttemptID, "")
	if err != nil {
		return time.Time{}, err
	}
	if order.Resources != nil && *order.Resources != fact.Resources {
		return time.Time{}, dborderowner.ErrDenied
	}
	return time.Time{}, nil
}

func (c *nativeEffectChecks) confirmPublication(ctx context.Context, fact dborderowner.PublicationAttestation) (time.Time, error) {
	order, err := c.currentOrder(ctx, fact.Key, fact.AttemptID, "")
	if err != nil {
		return time.Time{}, err
	}
	expected, err := c.expectedBinding(fact.Key)
	if err != nil {
		return time.Time{}, err
	}
	if order.Resources == nil || *order.Resources != fact.Resources || fact.Binding != expected || fact.Vault != c.vault ||
		(order.Publication != nil && order.Publication.Enrollment != fact.Enrollment) {
		return time.Time{}, dborderowner.ErrDenied
	}
	return time.Time{}, nil
}

func (c *nativeEffectChecks) confirmCorrelation(ctx context.Context, fact dborderowner.NativeEffectAttestation) (time.Time, error) {
	order := fact.Effects[0].Dispatch.Permit.Intent.Order
	if order.Key != fact.Resources.Key || order.AttemptID != fact.Resources.AttemptID || order.DecisionID == "" {
		return time.Time{}, dborderowner.ErrDenied
	}
	if _, err := c.currentOrder(ctx, order.Key, order.AttemptID, order.DecisionID); err != nil {
		return time.Time{}, err
	}
	isPublication := fact.Publication != (dborderowner.PublicationAttestation{})
	receipts, enrollment, err := c.readApplied(ctx, order, isPublication)
	if err != nil {
		return time.Time{}, err
	}
	if receipts != fact.Effects || enrollment != fact.Publication.Enrollment {
		return time.Time{}, dborderowner.ErrDenied
	}
	live, err := c.observeResources(ctx, order, receipts)
	if err != nil {
		return time.Time{}, err
	}
	if live != fact.Resources.Resources {
		return time.Time{}, dborderowner.ErrDenied
	}
	if !isPublication {
		return time.Time{}, nil
	}
	current, err := c.observeBinding(ctx, order)
	if err != nil {
		return time.Time{}, err
	}
	if current.Outcome != receipts[4].Resolution.Outcome || current.Enrollment != enrollment ||
		current.Version != "1" || current.ValidUntil.IsZero() {
		return time.Time{}, dborderowner.ErrDenied
	}
	return current.ValidUntil, nil
}

func (c *nativeEffectChecks) observeResources(ctx context.Context, order dborderowner.EffectOrder, receipts [5]dborderowner.AppliedEffect) (dborderowner.Resources, error) {
	var empty dborderowner.Resources
	objects, err := c.resolveObjects(ctx, order)
	if err != nil {
		return empty, err
	}
	operations := [...]dborderowner.EffectOperation{dborderowner.CreateCluster, dborderowner.CreateDatabase,
		dborderowner.CreateMigrationRole, dborderowner.CreateRuntimeRole}
	var uids [len(operations)]string
	seenUIDs := map[string]bool{c.namespace.NamespaceUID: true}
	seenAudits := make(map[string]bool, len(operations))
	for i, operation := range operations {
		result, err := c.cnpgOutcome(ctx, order, operation, objects)
		if err != nil {
			return empty, err
		}
		if result.Outcome != receipts[i].Resolution.Outcome || seenUIDs[result.ObjectUID] || seenAudits[result.AuditID] {
			return empty, dborderowner.ErrDenied
		}
		uids[i] = result.ObjectUID
		seenUIDs[result.ObjectUID], seenAudits[result.AuditID] = true, true
	}
	return dborderowner.Resources{ClusterID: c.namespace.ClusterID, NamespaceUID: c.namespace.NamespaceUID,
		DatabaseClusterUID: uids[0], DatabaseUID: uids[1], RuntimeRoleUID: uids[3]}, nil
}

func (c *nativeEffectChecks) cnpgOutcome(ctx context.Context, order dborderowner.EffectOrder, operation dborderowner.EffectOperation,
	objects []dbordereffect.CNPGCreateObject,
) (dbordereffect.CNPGCreateObservation, error) {
	index := slices.IndexFunc(objects, func(obj dbordereffect.CNPGCreateObject) bool { return obj.Operation == operation })
	if index < 0 || objects[index].Target.NamespaceTarget != c.namespace {
		return dbordereffect.CNPGCreateObservation{}, dborderowner.ErrDenied
	}
	return c.observeCNPG(ctx, objects[index].Target, order, operation)
}
