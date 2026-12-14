// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"strconv"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// DeliveryBindings derives the protected file set from an approved workload plan.
func (plan *WorkloadPlan) DeliveryBindings() ([]workloaddelivery.Binding, bool) {
	if plan == nil || len(plan.Bindings) != len(plan.Render) || plan.Render == nil || plan.Bindings == nil {
		return nil, false
	}
	kinds := make(map[string]string, len(plan.Bindings))
	for _, binding := range plan.Bindings {
		kinds[binding.Slot] = binding.Kind
	}
	bindings := make([]workloaddelivery.Binding, 0, len(plan.Render))
	for _, entry := range plan.Render {
		binding := workloaddelivery.Binding{
			Reference: workloaddelivery.Reference{Path: entry.VaultDataPath, Version: strconv.FormatInt(int64(entry.VaultKVVersion), 10)},
			Kind:      kinds[entry.Slot], Key: entry.Key, FileName: entry.FileName,
		}
		if !workloaddelivery.ValidBinding(binding) {
			return nil, false
		}
		delete(kinds, entry.Slot)
		bindings = append(bindings, binding)
	}
	return bindings, len(kinds) == 0
}
