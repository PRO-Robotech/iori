// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ReadNativeDatabaseBindings resolves only the selectors from this accepted
// target. It preserves the absence of database bindings as a local operation.
func ReadNativeDatabaseBindings(ctx context.Context, target *ioriv1.ControllerTarget, scope workloaddelivery.Scope,
	serviceAccountID, clientID string, owner referencemeta.DatabaseWorkloadReader,
) ([]referencemeta.DatabaseWorkloadBinding, error) {
	selectors, err := NativeDatabaseSelectors(target, scope.ComponentID)
	if err != nil {
		return nil, workloadfence.ErrInvalid
	}
	if len(selectors) == 0 {
		return nil, nil
	}
	snapshot, summary := target.GetCurrent(), target.GetTarget()
	address := summary.GetAddress()
	specDigest := snapshot.GetSpecDigest()
	if !scope.ValidForPreparation() || !workloaddelivery.ValidMaterialDigest(specDigest) ||
		scope.AccountID != address.GetAccountId() || scope.ProjectID != address.GetProjectId() ||
		scope.ApplicationID != address.GetApplicationId() || scope.EnvironmentID != address.GetEnvironmentId() ||
		scope.AssignmentGeneration != strconv.FormatInt(summary.GetGeneration(), 10) ||
		scope.Revision != strconv.FormatInt(snapshot.GetRevision(), 10) || summary.GetRevision() != snapshot.GetRevision() {
		return nil, workloadfence.ErrInvalid
	}
	if owner == nil || ctx == nil || ctx.Err() != nil {
		return nil, workloadfence.ErrUnavailable
	}
	bindings, err := owner.ReadWorkloadBindings(ctx, referencemeta.DatabaseWorkloadQuery{
		Scope: scope, ServiceAccountID: serviceAccountID, ClientID: clientID, PrepareSpecDigest: specDigest, Selectors: selectors,
	})
	if err != nil || ctx.Err() != nil {
		return nil, workloadfence.ErrUnavailable
	}
	if bindings == nil {
		return nil, workloadfence.ErrDenied
	}
	if len(bindings) != len(selectors) {
		return nil, workloadfence.ErrUnavailable
	}
	for i, binding := range bindings {
		if binding.Selector != selectors[i] {
			return nil, workloadfence.ErrUnavailable
		}
	}
	return bindings, nil
}

// ResolveNativeBindings derives logical bindings and their immutable physical
// coordinates from the accepted Deployment specification. Database references
// require exact metadata from the database owner.
func ResolveNativeBindings(address store.Address, componentID string, vault vaultkv.Endpoint, databaseMounts []string,
	target *ioriv1.ControllerTarget, database []referencemeta.DatabaseWorkloadBinding, scope workloaddelivery.Scope,
) ([]statusevidence.Binding, []effectreadback.WorkloadRenderBinding, error) {
	bindings, err := nativeComponentBindings(target, componentID)
	if err != nil {
		return nil, nil, err
	}
	if len(database) > len(bindings) {
		return nil, nil, workloadfence.ErrInvalid
	}
	if len(database) != 0 && !nativeDatabaseScope(scope, address, componentID, target) {
		return nil, nil, workloadfence.ErrDenied
	}
	db := make(map[string]referencemeta.DatabaseWorkloadBinding, len(database))
	for _, entry := range database {
		if _, exists := db[entry.Selector.Slot]; exists {
			return nil, nil, workloadfence.ErrInvalid
		}
		db[entry.Selector.Slot] = entry
	}
	logical := make([]statusevidence.Binding, 0, len(bindings))
	physical := make([]effectreadback.WorkloadRenderBinding, 0, len(bindings))
	for _, binding := range bindings {
		slot, key := binding.GetEnvName(), binding.GetKey()
		ref := binding.GetRef()
		entry := statusevidence.Binding{Kind: binding.GetKind(), ID: ref.GetId(), Version: ref.GetVersion(), Slot: slot}
		version := int64(1)
		var path, digest string
		if entry.Kind == "database" {
			record, found := db[slot]
			if !found {
				return nil, nil, workloadfence.ErrUnavailable
			}
			expected := nativeDatabaseSelector(binding)
			if record.Selector != expected || !record.ValidForScope(vault, databaseMounts, scope) {
				return nil, nil, workloadfence.ErrDenied
			}
			version, _ = strconv.ParseInt(record.Reference.Version, 10, 64)
			path = record.Reference.Path
			digest, err = record.BindingDigest()
			if err != nil {
				return nil, nil, workloadfence.ErrDenied
			}
			delete(db, slot)
		} else {
			var err error
			path, err = ManagedBindingPath(address, vault, entry)
			if err != nil {
				return nil, nil, err
			}
		}
		render := effectreadback.NewWorkloadRenderBinding(slot, path, version, key, "binding-"+strings.ToLower(slot)+".json")
		render.DatabaseBindingDigest = digest
		physical = append(physical, render)
		logical = append(logical, entry)
	}
	if len(db) != 0 {
		return nil, nil, workloadfence.ErrDenied
	}
	return logical, physical, nil
}

func nativeDatabaseScope(scope workloaddelivery.Scope, address store.Address, componentID string, target *ioriv1.ControllerTarget) bool {
	summary, snapshot := target.GetTarget(), target.GetCurrent()
	return scope.ValidForPreparation() && scope.AccountID == address.AccountID && scope.ProjectID == address.ProjectID &&
		scope.ApplicationID == address.ApplicationID && scope.EnvironmentID == address.EnvironmentID && scope.ComponentID == componentID &&
		scope.AssignmentGeneration == strconv.FormatInt(summary.GetGeneration(), 10) && scope.Revision == strconv.FormatInt(snapshot.GetRevision(), 10) &&
		summary.GetRevision() == snapshot.GetRevision()
}

// NativeDatabaseSelectors derives the complete ordered database selector set
// for the component in the accepted revision.
func NativeDatabaseSelectors(target *ioriv1.ControllerTarget, componentID string) ([]referencemeta.DatabaseWorkloadSelector, error) {
	bindings, err := nativeComponentBindings(target, componentID)
	if err != nil {
		return nil, err
	}
	var selectors []referencemeta.DatabaseWorkloadSelector
	for _, binding := range bindings {
		if binding.GetKind() == "database" {
			selectors = append(selectors, nativeDatabaseSelector(binding))
		}
	}
	return selectors, nil
}

func nativeComponentBindings(target *ioriv1.ControllerTarget, componentID string) ([]*ioriv1.EnvBinding, error) {
	components := target.GetCurrent().GetSpec().GetComponents()
	index := slices.IndexFunc(components, func(component *ioriv1.ComponentSpec) bool {
		return component.GetComponentId() == componentID
	})
	if index < 0 {
		return nil, workloadfence.ErrDenied
	}
	bindings := slices.Clone(components[index].GetBindings())
	if len(bindings) > 32 || slices.ContainsFunc(components[index+1:], func(component *ioriv1.ComponentSpec) bool {
		return component.GetComponentId() == componentID
	}) {
		return nil, workloadfence.ErrInvalid
	}
	slices.SortFunc(bindings, func(left, right *ioriv1.EnvBinding) int {
		return strings.Compare(left.GetEnvName(), right.GetEnvName())
	})
	for i, binding := range bindings {
		if binding.GetEnvName() == "" || (i > 0 && binding.GetEnvName() == bindings[i-1].GetEnvName()) {
			return nil, workloadfence.ErrInvalid
		}
	}
	return bindings, nil
}

func nativeDatabaseSelector(binding *ioriv1.EnvBinding) referencemeta.DatabaseWorkloadSelector {
	ref := binding.GetRef()
	return referencemeta.DatabaseWorkloadSelector{Slot: binding.GetEnvName(), SourceID: ref.GetId(), Version: ref.GetVersion(), Key: binding.GetKey()}
}

// ManagedBindingPath selects the exact managed KV version for a logical binding.
func ManagedBindingPath(address store.Address, vault vaultkv.Endpoint, binding statusevidence.Binding) (string, error) {
	version, err := strconv.ParseInt(binding.Version, 10, 64)
	if err != nil || version <= 0 || strconv.FormatInt(version, 10) != binding.Version {
		return "", workloadfence.ErrDenied
	}
	var kv vaultkv.Client
	path, err := kv.Path(vaultkv.Target{AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
		EnvironmentID: address.EnvironmentID, Kind: vaultkv.Kind(binding.Kind), ResourceID: binding.ID, Version: version})
	if err != nil {
		return "", workloadfence.ErrDenied
	}
	return vault.KVMount + "/data/" + path, nil
}
