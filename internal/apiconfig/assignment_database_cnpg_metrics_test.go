// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestCNPGMetricsRetirementRequiresPositiveEvidence(t *testing.T) {
	scope := dborderowner.Scope{InstallationID: "fixture", Address: store.Address{AccountID: "account",
		ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	target := dbordereffect.CNPGTenantMetricsTarget{Order: dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "notes"}}}
	current := func(ids ...string) *ioriv1.ControllerTarget {
		spec := &ioriv1.ApplicationSpec{}
		for _, id := range ids {
			spec.DatabaseRequests = append(spec.DatabaseRequests, &ioriv1.DatabaseRequest{Id: id})
		}
		return &ioriv1.ControllerTarget{Current: &ioriv1.SpecSnapshot{Spec: spec}}
	}
	for _, tc := range []struct {
		name            string
		current         *ioriv1.ControllerTarget
		lookupErr       error
		clusterGone     bool
		clusterErr      error
		wantClusterRead bool
		wantDelete      bool
	}{
		{name: "declared database remains", current: current("notes"), wantClusterRead: true},
		{name: "exact successful declaration removed request", current: current("notes-shadow"), wantDelete: true},
		{name: "unavailable source cannot remove", lookupErr: dborderowner.ErrUnavailable, wantClusterRead: true},
		{name: "denied source cannot remove", lookupErr: dborderowner.ErrDenied, wantClusterRead: true},
		{name: "missing declaration response is inconclusive", wantClusterRead: true},
		{name: "independent Cluster evidence can remove exact old lifetime", lookupErr: dborderowner.ErrNotFound, wantClusterRead: true,
			clusterGone: true, wantDelete: true},
		{name: "unavailable Kubernetes cannot remove", current: current("notes"), wantClusterRead: true, clusterErr: dborderowner.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := func(_ context.Context, got dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
				if got != scope {
					t.Fatal("retirement queried another scope")
				}
				return tc.current, tc.lookupErr
			}
			var checked bool
			check := func(_ context.Context, got dbordereffect.CNPGTenantMetricsTarget) (bool, error) {
				checked = true
				if got != target {
					t.Fatal("retirement changed the native target")
				}
				return tc.clusterGone, tc.clusterErr
			}
			remove, err := cnpgMetricsRetired(t.Context(), target, read, check)
			if remove != tc.wantDelete || !errors.Is(err, tc.clusterErr) || checked != tc.wantClusterRead {
				t.Fatalf("remove=%t cluster read=%t error=%v", remove, checked, err)
			}
		})
	}
}
