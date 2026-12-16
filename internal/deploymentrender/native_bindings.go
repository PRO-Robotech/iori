// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ResolveNativeBindings derives logical bindings and their immutable physical
// coordinates from the accepted Deployment specification. Database references
// require exact metadata from the database owner.
func ResolveNativeBindings(address store.Address, componentID string, vault vaultkv.Endpoint, databaseMounts []string,
	target *ioriv1.ControllerTarget, database []referencemeta.DatabaseWorkloadBinding,
) ([]statusevidence.Binding, []effectreadback.WorkloadRenderBinding, error) {
	components := target.GetCurrent().GetSpec().GetComponents()
	index := slices.IndexFunc(components, func(component *ioriv1.ComponentSpec) bool {
		return component.GetComponentId() == componentID
	})
	if index < 0 {
		return nil, nil, workloadfence.ErrDenied
	}
	bindings := slices.Clone(components[index].GetBindings())
	if len(bindings) > 32 || len(database) > len(bindings) {
		return nil, nil, workloadfence.ErrInvalid
	}
	slices.SortFunc(bindings, func(left, right *ioriv1.EnvBinding) int {
		return strings.Compare(left.GetEnvName(), right.GetEnvName())
	})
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
		var path string
		if entry.Kind == "database" {
			record, found := db[slot]
			if !found {
				return nil, nil, workloadfence.ErrUnavailable
			}
			expected := referencemeta.DatabaseWorkloadSelector{Slot: slot, SourceID: entry.ID, Version: entry.Version, Key: key}
			if record.Selector != expected || !record.ValidFor(vault, databaseMounts) {
				return nil, nil, workloadfence.ErrDenied
			}
			version, _ = strconv.ParseInt(record.Reference.Version, 10, 64)
			path = record.Reference.Path
			delete(db, slot)
		} else {
			var err error
			path, err = ManagedBindingPath(address, vault, entry)
			if err != nil {
				return nil, nil, err
			}
		}
		physical = append(physical, effectreadback.NewWorkloadRenderBinding(slot, path, version, key, "binding-"+strings.ToLower(slot)+".json"))
		logical = append(logical, entry)
	}
	if len(db) != 0 {
		return nil, nil, workloadfence.ErrDenied
	}
	return logical, physical, nil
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
