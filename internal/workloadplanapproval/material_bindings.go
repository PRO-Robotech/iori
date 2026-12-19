// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func (f *MaterialFactory) materialBindings(plan *effectreadback.WorkloadPlan) ([]workloaddelivery.Binding, error) {
	if plan.Bindings == nil || plan.Render == nil || len(plan.Bindings) != len(plan.Render) || len(plan.Bindings) > 32 {
		return nil, workloadfence.ErrInvalid
	}
	logical := make(map[string]statusevidence.Binding, len(plan.Bindings))
	for _, entry := range plan.Bindings {
		if _, exists := logical[entry.Slot]; exists {
			return nil, workloadfence.ErrInvalid
		}
		logical[entry.Slot] = entry
	}
	render := slices.Clone(plan.Render)
	slices.SortFunc(render, func(left, right effectreadback.WorkloadRenderBinding) int {
		return strings.Compare(left.Slot, right.Slot)
	})
	result := make([]workloaddelivery.Binding, 0, len(render))
	for _, entry := range render {
		binding, found := logical[entry.Slot]
		file := workloaddelivery.Binding{
			Reference: workloaddelivery.Reference{Path: entry.VaultDataPath, Version: strconv.FormatInt(int64(entry.VaultKVVersion), 10)},
			Kind:      binding.Kind, Key: entry.Key, FileName: entry.FileName, DatabaseBindingDigest: entry.DatabaseBindingDigest,
		}
		if !found || entry.EnvName != entry.Slot || file.FileName != "binding-"+strings.ToLower(entry.Slot)+".json" ||
			!workloaddelivery.ValidBinding(file) {
			return nil, workloadfence.ErrDenied
		}
		if binding.Kind == "database" {
			mount, _, _ := strings.Cut(file.Path, "/data/")
			if !slices.Contains(f.config.DatabaseMounts, mount) {
				return nil, workloadfence.ErrDenied
			}
		} else {
			path, err := deploymentrender.ManagedBindingPath(f.config.Key.Address, f.config.Vault, binding)
			if err != nil || path != file.Path {
				return nil, workloadfence.ErrDenied
			}
		}
		delete(logical, entry.Slot)
		result = append(result, file)
	}
	return result, nil
}
