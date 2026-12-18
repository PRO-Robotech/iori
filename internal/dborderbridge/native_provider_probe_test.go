// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestNativeDatabaseProviderProbeBindsScopeAndEarliestEvidence(t *testing.T) {
	scope := dborderowner.Scope{InstallationID: "fixture", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	want := time.Now().Add(time.Second).UTC()
	var writerCalls atomic.Int32
	checkWriter := func(_ context.Context, got dborderowner.Scope) error {
		writerCalls.Add(1)
		if got != scope {
			t.Error("writer checked for another environment")
		}
		return nil
	}
	cnpg := func(context.Context) (time.Time, error) { return want.Add(time.Minute), nil }
	bao := func(context.Context) (time.Time, error) { return want, nil }
	probe := nativeDatabaseProviderProbe(scope, checkWriter, cnpg, bao)
	foreign := scope
	foreign.Address.EnvironmentID = "ien-00000000000000002"
	if until, err := probe(t.Context(), foreign, spec.DatabaseClassPostgresSmall); !until.IsZero() || !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("unexpected foreign probe: %v, %v", until, err)
	}
	if until, err := probe(t.Context(), scope, "unsupported"); !until.IsZero() || err != nil || writerCalls.Load() != 0 {
		t.Fatalf("unsupported class queried availability: %v, %v", until, err)
	}
	if until, err := probe(t.Context(), scope, spec.DatabaseClassPostgresSmall); !until.Equal(want) || err != nil || writerCalls.Load() != 1 {
		t.Fatalf("exact writer and earliest provider evidence not used: %v, %v", until, err)
	}
	for _, failure := range []func(context.Context) (time.Time, error){
		func(context.Context) (time.Time, error) { return time.Now().Add(-time.Second), nil },
		func(context.Context) (time.Time, error) { return time.Time{}, dborderowner.ErrDenied },
	} {
		probe = nativeDatabaseProviderProbe(scope, checkWriter, cnpg, failure)
		if until, err := probe(t.Context(), scope, spec.DatabaseClassPostgresSmall); !until.IsZero() || !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("returned availability without fresh authority: %v, %v", until, err)
		}
	}
}

func TestNativeDatabaseProviderProbeBindsPerOrderEnrollmentNames(t *testing.T) {
	scope := dborderowner.Scope{InstallationID: "fixture", Address: store.Address{AccountID: "account", ProjectID: "project",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	names, err := dbordereffect.DatabaseEnrollmentNames(scope, "a08deee8-57d8-4ba4-acaf-f8512b433fb7")
	if err != nil {
		t.Fatal(err)
	}
	query := dbordereffect.OpenBaoBindingIssuanceQuery{Claim: dbordereffect.OpenBaoBindingClaim{Target: dbordereffect.OpenBaoBindingTarget{
		Binding: dborderowner.Binding{SourceID: "db-" + strings.Repeat("a", 64)},
	}}}
	name, err := names.OrderName(query.Claim.Target.Binding.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ role, policy string }{
		{name, name},
		{"foreign-role", name},
		{name, "foreign-policy"},
	} {
		reader := databaseEnrollmentLeaseReader(names, func(_ context.Context, got dbordereffect.OpenBaoBindingIssuanceQuery) (dbordereffect.OpenBaoBindingEnrollmentLease, []byte, error) {
			if got != query {
				t.Fatal("read a different order")
			}
			return dbordereffect.OpenBaoBindingEnrollmentLease{Query: query, Role: tc.role, Policy: tc.policy}, []byte("original-proof"), nil
		})
		lease, proof, err := reader(t.Context(), query)
		if tc.role == name && tc.policy == name {
			if err != nil || lease.Query != query || string(proof) != "original-proof" {
				t.Fatalf("exact order lease was not forwarded: %v", err)
			}
		} else if !errors.Is(err, dborderowner.ErrDenied) || len(proof) != 0 || lease.Role != "" {
			t.Fatalf("foreign role or policy was accepted: %v", err)
		}
	}
}
