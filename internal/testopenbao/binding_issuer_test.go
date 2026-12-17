// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testopenbao

import (
	"net/http"
	"testing"
)

func TestRevocationPendingOnlyForSpentToken(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		uses   any
		want   bool
	}{
		{"pending", http.StatusOK, float64(-1), true},
		{"unlimited", http.StatusOK, float64(0), false},
		{"remaining", http.StatusOK, float64(1), false},
		{"unknown", http.StatusOK, float64(-2), false},
		{"string", http.StatusOK, "-1", false},
		{"missing", http.StatusOK, nil, false},
		{"unexpected status", http.StatusServiceUnavailable, float64(-1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := map[string]any{"data": map[string]any{"num_uses": tc.uses}}
			if got := revocationPending(tc.status, reply); got != tc.want {
				t.Fatalf("pending = %v, want %v", got, tc.want)
			}
		})
	}
}
