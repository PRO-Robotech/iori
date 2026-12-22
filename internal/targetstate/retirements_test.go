// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package targetstate

import (
	"testing"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestHasRetirements(t *testing.T) {
	for mask := 0; mask < 8; mask++ {
		target := &ioriv1.ControllerTarget{MoreWorkloadRetirements: mask&1 != 0}
		if mask&2 != 0 {
			target.WorkloadRetirements = []*ioriv1.WorkloadRetirement{{}}
		}
		if mask&4 != 0 {
			target.RouteRetirements = []*ioriv1.RouteRetirement{{}}
		}
		if HasRetirements(target) != (mask != 0) {
			t.Errorf("retirement flags %03b were misclassified", mask)
		}
	}
}
