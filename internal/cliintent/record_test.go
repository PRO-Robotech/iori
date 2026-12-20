// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"strings"
	"testing"
	"time"
)

func TestPromotionSourceComponentIDNameForm(t *testing.T) {
	observed := time.Unix(1, 0).UTC()
	source := PromotionSource{
		Address: Target{
			AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
			ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
		},
		Revision: 1, AssignmentGeneration: 1, EvaluatedAt: observed, ObservedAt: observed,
		ReportOperationID: "ior00000000000000001",
		Components:        []PromotionComponent{{Kind: "web", Digest: "sha256:" + strings.Repeat("a", 64)}},
	}
	target := Target{EnvironmentID: "ien-00000000000000002"}
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{"0", true},
		{"a" + strings.Repeat("-", 61) + "z", true},
		{"a" + strings.Repeat("-", 62) + "z", false},
		{"-edge", false},
		{"edge-", false},
		{"in_side", false},
		{"Upper", false},
		{"aéz", false},
	} {
		source.Components[0].ID = tc.id
		if got := source.valid(target); got != tc.want {
			t.Errorf("promotion component ID %q = %v, want %v", tc.id, got, tc.want)
		}
	}
}
