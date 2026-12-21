//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// Re-read the approved plan for the authenticated Pod. The caller never
// chooses logical database selectors or a physical OpenBao namespace.
type databaseGuard struct {
	primary vaultkv.Endpoint
	mount   string
	plan    func(context.Context, workloadgrant.Approval) (*effectreadback.WorkloadPlan, error)
	observe func(context.Context, referencemeta.DatabaseWorkloadQuery) ([]referencemeta.DatabaseWorkloadBinding, time.Time, error)
	read    func(context.Context, dborderowner.OpenBaoDatabaseDataRead) (string, error)
	network *cnpgNetworkDirectory
}

func (o *nativeWorkloadObservation) databaseApprovedPlan(ctx context.Context, approval workloadgrant.Approval) (*effectreadback.WorkloadPlan, error) {
	r, err := o.resolve(ctx, approval.Query.PodUID)
	if err != nil || r == nil || !r.matchesApproval(approval) || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	record, err := o.plans.FindApprovedWorkloadPlan(ctx, r.selection)
	if err != nil || record == nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	plan, err := effectreadback.DecodeApprovedWorkloadPlanSnapshot(r.selection, *record)
	if err != nil || plan == nil || plan.DirectDelivery == nil || approval.Query.MaterialDigest != plan.DirectDelivery.MaterialDigest ||
		approval.ACLDigest != plan.ACLDigest || approval.Scope.LaunchPlanDigest != plan.LaunchPlanDigest ||
		approval.Scope.NamespaceUID != plan.NamespaceUID || approval.Scope.ServiceAccountUID != plan.ServiceAccountUID ||
		approval.Scope.ProfileDigest != plan.ProfileDigest || plan.ClusterID != o.cluster || approval.FenceTargetID != plan.Target.TargetID {
		return nil, vaultkv.ErrUnavailable
	}
	return plan, nil
}

type databaseGuardSlot struct {
	selector referencemeta.DatabaseWorkloadSelector
	ref      workloaddelivery.Reference
	digest   string
}

func databaseGuardSlots(plan *effectreadback.WorkloadPlan, mount string) ([]databaseGuardSlot, error) {
	if plan == nil {
		return nil, vaultkv.ErrUnavailable
	}
	files, ok := plan.DeliveryBindings()
	if !ok {
		return nil, vaultkv.ErrUnavailable
	}
	logical := make(map[string]statusevidence.Binding, len(plan.Bindings))
	for _, binding := range plan.Bindings {
		logical[binding.Slot] = binding
	}
	var slots []databaseGuardSlot
	for i, file := range files {
		if file.Kind != "database" {
			continue
		}
		if file.Version != "1" || !strings.HasPrefix(file.Path, mount+"/data/") || (file.Key != "dsn" && file.Key != "ca") {
			return nil, vaultkv.ErrUnavailable
		}
		item := logical[plan.Render[i].Slot]
		slots = append(slots, databaseGuardSlot{selector: referencemeta.DatabaseWorkloadSelector{
			Slot: item.Slot, SourceID: item.ID, Version: item.Version, Key: file.Key,
		}, ref: file.Reference, digest: file.DatabaseBindingDigest})
	}
	if len(slots) == 0 {
		return nil, vaultkv.ErrUnavailable
	}
	return slots, nil
}

// Request the complete declaration. A revoked member of the same plan,
// including an unrelated KV document, invalidates the entire batch.
func (g databaseGuard) validate(ctx context.Context, approval workloadgrant.Approval, slots []databaseGuardSlot) ([]referencemeta.DatabaseWorkloadBinding, time.Time, error) {
	return g.bindings(ctx, approval.Scope, approval.ServiceAccountID, approval.ClientID, slots)
}

func (g databaseGuard) bindings(ctx context.Context, scope workloaddelivery.Scope, account, client string, slots []databaseGuardSlot) ([]referencemeta.DatabaseWorkloadBinding, time.Time, error) {
	q := referencemeta.DatabaseWorkloadQuery{Scope: scope, ServiceAccountID: account, ClientID: client}
	for _, slot := range slots {
		q.Selectors = append(q.Selectors, slot.selector)
	}
	facts, until, err := g.observe(ctx, q)
	if err != nil || ctx.Err() != nil || len(facts) != len(slots) || !time.Now().Before(until) {
		return nil, time.Time{}, vaultkv.ErrUnavailable
	}
	for i, fact := range facts {
		slot := slots[i]
		if fact.Selector != slot.selector || fact.Reference != slot.ref || !fact.ValidForScope(g.primary, []string{g.mount}, scope) {
			return nil, time.Time{}, vaultkv.ErrUnavailable
		}
		actual, err := fact.BindingDigest()
		if err != nil || actual != slot.digest {
			return nil, time.Time{}, vaultkv.ErrUnavailable
		}
	}
	return slices.Clone(facts), until, nil
}

func (g databaseGuard) authorize(ctx context.Context, approval workloadgrant.Approval, ref workloaddelivery.Reference, keys, digests []string) (vaultpath.DatabaseReadPermit, error) {
	var none vaultpath.DatabaseReadPermit
	if ctx == nil || ctx.Err() != nil || !approval.Scope.Valid() || !ref.Valid() || ref.Version != "1" || len(keys) == 0 ||
		len(keys) > 2 || g.plan == nil || g.observe == nil || g.read == nil || g.primary.Namespace != "" ||
		!workloaddelivery.ValidDatabaseMounts(g.primary, []string{g.mount}) {
		return none, vaultkv.ErrUnavailable
	}
	plan, err := g.plan(ctx, approval)
	if err != nil || ctx.Err() != nil {
		return none, vaultkv.ErrUnavailable
	}
	slots, err := databaseGuardSlots(plan, g.mount)
	if err != nil {
		return none, err
	}
	var expectedKeys, expectedDigests []string
	byKey := make(map[string]int)
	for i, slot := range slots {
		if slot.ref != ref {
			continue
		}
		if previous, found := byKey[slot.selector.Key]; found {
			// Repeated uses of the same key must belong to the same order.
			other := slots[previous].selector
			if other.SourceID != slot.selector.SourceID || other.Version != slot.selector.Version {
				return none, vaultkv.ErrUnavailable
			}
		} else {
			expectedKeys = append(expectedKeys, slot.selector.Key)
			byKey[slot.selector.Key] = i
		}
		expectedDigests = append(expectedDigests, slot.digest)
	}
	slices.Sort(expectedKeys)
	slices.Sort(expectedDigests)
	if !slices.Equal(keys, expectedKeys) || !slices.Equal(expectedDigests, digests) {
		return none, vaultkv.ErrUnavailable
	}
	facts, until, err := g.validate(ctx, approval, slots)
	if err != nil {
		return none, err
	}
	var used atomic.Bool
	return vaultpath.DatabaseReadPermit{ValidUntil: until, Read: func(ctx context.Context) ([]string, error) {
		if ctx == nil || ctx.Err() != nil || !used.CompareAndSwap(false, true) || !time.Now().Before(until) {
			return nil, vaultkv.ErrUnavailable
		}
		ctx, cancel := context.WithDeadline(ctx, until)
		defer cancel()
		values := make([]string, len(expectedKeys))
		for j, key := range expectedKeys {
			i := byKey[key]
			value, err := g.read(ctx, dborderowner.OpenBaoDatabaseDataRead{
				Scope: approval.Scope, ServiceAccountID: approval.ServiceAccountID, ClientID: approval.ClientID,
				Selector: slots[i].selector, BindingDigest: slots[i].digest, Binding: facts[i], EvidenceExpiresAt: until,
			})
			if err != nil || value == "" || ctx.Err() != nil {
				clear(values)
				return nil, vaultkv.ErrUnavailable
			}
			values[j] = value
		}
		var ingress cnpgNetworkIntent
		if dsn, selected := byKey["dsn"]; g.network != nil && selected {
			value := values[slices.Index(expectedKeys, "dsn")]
			prepared, err := g.network.prepare(ctx, approval, slots, facts[dsn], value)
			if err != nil {
				clear(values)
				return nil, vaultkv.ErrUnavailable
			}
			ingress = prepared
		}
		latest, latestUntil, err := g.validate(ctx, approval, slots)
		if err != nil || ctx.Err() != nil || !slices.Equal(latest, facts) || !time.Now().Before(latestUntil) || !time.Now().Before(until) {
			clear(values)
			return nil, vaultkv.ErrUnavailable
		}
		if ingress.ClusterUID != "" {
			if err := g.network.wait.workload(ctx, ingress, latestUntil); err != nil {
				clear(values)
				return nil, vaultkv.ErrUnavailable
			}
		}
		return values, nil
	}}, nil
}
