// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func registryFixture(t *testing.T) (InstallationRegistry, *installationTargetFixture, dborderowner.ScopeEnrollment) {
	t.Helper()
	cfg, f := newInstallationBridgeConfig(t)
	r := InstallationRegistry{InstallationID: cfg.Scope.InstallationID, ControllerID: cfg.ControllerID, HomeAccountID: f.home,
		ClusterID: cfg.ClusterID, VaultAudience: "https://vault.test/workload", Targets: f, Workload: cfg.InstallationWorkload}
	f.target.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{
		ClusterId: r.ClusterID, ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001",
		Audience: r.VaultAudience, ExpiresAt: timestamppb.New(time.Now().UTC().Add(time.Minute)),
	}
	w, rd, err := dborderowner.ScopeProviderLoginNames(cfg.Scope, 1)
	if err != nil {
		t.Fatal(err)
	}
	return r, f, dborderowner.ScopeEnrollment{Scope: cfg.Scope, Generation: 1,
		Writer: dborderowner.ScopeLogin{Name: w, OID: 300}, Reader: dborderowner.ScopeLogin{Name: rd, OID: 301}}
}

func TestInstallationRegistryRequiresExactLiveFederation(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*installationTargetFixture)
	}{
		{"not enrolled", func(f *installationTargetFixture) { f.target.LiveWorkloadIdentity = nil }},
		{"another cluster", func(f *installationTargetFixture) { f.target.LiveWorkloadIdentity.ClusterId = "another" }},
		{"another audience", func(f *installationTargetFixture) { f.target.LiveWorkloadIdentity.Audience = "https://other.test" }},
		{"Kubernetes name is not the native subject", func(f *installationTargetFixture) {
			f.target.LiveWorkloadIdentity.ServiceAccountId = f.scope.Address.ApplicationID
		}},
		{"missing client", func(f *installationTargetFixture) { f.target.LiveWorkloadIdentity.ClientId = "" }},
		{"expired", func(f *installationTargetFixture) {
			f.target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Minute))
		}},
		{"unknown field", func(f *installationTargetFixture) {
			f.target.LiveWorkloadIdentity.ProtoReflect().SetUnknown([]byte{0x78, 0x01})
		}},
		{"other tenant", func(f *installationTargetFixture) { f.target.Target.Address.AccountId = "another" }},
		{"new controller", func(f *installationTargetFixture) { f.afterRead = func() { f.home = "another" } }},
		{"inactive", func(f *installationTargetFixture) { f.target.Target.Mode = "pending_barrier" }},
		{"new digest", func(f *installationTargetFixture) { f.target.Current.SpecDigest = "other" }},
		{"authority denied", func(f *installationTargetFixture) { f.targetErr = status.Error(codes.PermissionDenied, "denied") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, f, pair := registryFixture(t)
			tc.edit(f)
			if _, err := r.observe(t.Context(), pair.Scope); err == nil {
				t.Fatal("accepted incomplete or mismatched target")
			}
		})
	}
}

func TestInstallationRegistryRechecksBoundRolePairAndAssignment(t *testing.T) {
	r, f, pair := registryFixture(t)
	ctx := t.Context()
	binding, err := r.observe(ctx, pair.Scope)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := binding.evidence(pair)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	valid := true
	v := r.verifiers(binding, func(_ context.Context, other dborderowner.ScopeEnrollment) (bool, error) {
		calls++
		if pair != other {
			t.Fatal("asked provider to confirm a substituted pair")
		}
		return valid, nil
	})
	if verified, err := v.Enroll(ctx, pair, proof); err != nil || !verified.ValidUntil.Equal(binding.ExpiresAt) || calls != 1 {
		t.Fatalf("pair rejected: %v", err)
	}
	if expiry, err := v.ConfirmEnvironment(ctx, pair.Scope); err != nil || expiry != binding.ExpiresAt {
		t.Fatalf("lost actual expiry: %v", err)
	}
	other := pair
	other.Reader.OID++
	if result, _ := v.Enroll(ctx, other, proof); !result.ValidUntil.IsZero() || calls != 1 {
		t.Fatal("accepted substituted reader")
	}
	if result, _ := v.Enroll(ctx, pair, append(proof, 'x')); !result.ValidUntil.IsZero() || calls != 1 {
		t.Fatal("accepted altered evidence")
	}
	if result, _ := v.Retire(ctx, pair, proof); !result.ValidUntil.IsZero() {
		t.Fatal("registration evidence authorized retirement")
	}
	valid = false
	if result, _ := v.Enroll(ctx, pair, proof); !result.ValidUntil.IsZero() || calls != 2 {
		t.Fatal("accepted stale provider ledger")
	}
	f.target.LiveWorkloadIdentity.ServiceAccountId = "sva00000000000000002"
	if expiry, err := v.ConfirmEnvironment(ctx, pair.Scope); err != nil || !expiry.IsZero() {
		t.Fatal("identity changed during verification")
	}
	f.targetErr = status.Error(codes.Unavailable, "temporary")
	if expiry, err := v.ConfirmEnvironment(ctx, pair.Scope); !errors.Is(err, dborderowner.ErrUnavailable) || !expiry.IsZero() {
		t.Fatal("dependency failure treated as authorization")
	}
	f.targetErr = status.Error(codes.PermissionDenied, "denied")
	if expiry, err := v.ConfirmEnvironment(ctx, pair.Scope); err != nil || !expiry.IsZero() {
		t.Fatal("an explicit denial was not preserved")
	}
}
