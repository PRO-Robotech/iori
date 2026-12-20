// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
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

func TestInstallationRegistryKeepsOwnerOnExactConfirmedAssignment(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.ControllerTarget, InstallationScopeBinding)
		want error
	}{
		{"renewed identity", func(target *ioriv1.ControllerTarget, binding InstallationScopeBinding) {
			target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(binding.ExpiresAt.Add(time.Minute))
		}, nil},
		{"shorter identity lease", func(target *ioriv1.ControllerTarget, binding InstallationScopeBinding) {
			target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(binding.ExpiresAt.Add(-time.Second))
		}, dborderowner.ErrDenied},
		{"changed identity client", func(target *ioriv1.ControllerTarget, _ InstallationScopeBinding) {
			target.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
		}, dborderowner.ErrDenied},
		{"new revision", func(target *ioriv1.ControllerTarget, binding InstallationScopeBinding) {
			target.Target.Revision = proto.Int64(binding.Revision + 1)
			target.Current.Revision = binding.Revision + 1
		}, dborderowner.ErrDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry, fixture, pair := registryFixture(t)
			binding, err := registry.observe(t.Context(), pair.Scope)
			if err != nil {
				t.Fatal(err)
			}
			tc.edit(fixture.target, binding)
			target, err := registry.ReadBoundTarget(t.Context(), binding)
			if !errors.Is(err, tc.want) || (target == nil) != (tc.want != nil) {
				t.Fatalf("bound target = %v, error = %v", target != nil, err)
			}
			if tc.want != nil {
				confirmed := ConfirmedScopeEnrollment{Enrollment: pair, Binding: binding}
				if err := registry.ConfirmEnrollment(t.Context(), confirmed, nil, nil); !errors.Is(err, tc.want) {
					t.Fatalf("changed authority reached registrar: %v", err)
				}
				if id, err := registry.ConfirmOpenBaoEnrollmentGeneration(t.Context(), confirmed, nil, nil); id != "" || !errors.Is(err, tc.want) {
					t.Fatalf("changed authority reached the OpenBao generation reader: %v", err)
				}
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

func TestInstallationRegistryReturnsOnlyReconfirmedEnrollment(t *testing.T) {
	fullAttempt := []string{"allocate", "enroll", "confirm"}
	for _, tc := range []struct {
		name         string
		allocation   func(*dborderowner.ScopeEnrollment)
		afterConfirm func(*installationTargetFixture)
		cancel       bool
		failAt       string
		failure      error
		want         error
		steps        []string
		readback     bool
		noApproval   bool
	}{
		{name: "exact pair and live assignment", steps: fullAttempt, readback: true},
		{name: "readback without WAL approval", noApproval: true, steps: fullAttempt, readback: true, want: dborderowner.ErrUnavailable},
		{name: "allocation failed", failAt: "allocate", failure: dborderowner.ErrUnavailable, want: dborderowner.ErrUnavailable,
			steps: fullAttempt[:1]},
		{name: "foreign allocated scope", allocation: func(p *dborderowner.ScopeEnrollment) { p.Scope.Address.ProjectID = "foreign" },
			want: dborderowner.ErrDenied, steps: fullAttempt[:1]},
		{name: "login names from another generation", allocation: func(p *dborderowner.ScopeEnrollment) { p.Generation++ },
			want: dborderowner.ErrDenied, steps: fullAttempt[:1]},
		{name: "SQL enrollment failed", failAt: "enroll", failure: dborderowner.ErrDenied, want: dborderowner.ErrDenied,
			steps: fullAttempt[:2]},
		{name: "readback saw a different enrollment generation", failAt: "confirm", failure: dborderowner.ErrConflict,
			want: dborderowner.ErrConflict, steps: fullAttempt},
		{name: "readback lost WAL confirmation", failAt: "confirm", failure: dborderowner.ErrUnavailable,
			want: dborderowner.ErrUnavailable, steps: fullAttempt},
		{name: "workload ServiceAccount rotated", afterConfirm: func(f *installationTargetFixture) {
			f.target.LiveWorkloadIdentity.ServiceAccountId = "sva00000000000000002"
		}, want: dborderowner.ErrDenied, steps: fullAttempt, readback: true},
		{name: "workload OAuth client rotated", afterConfirm: func(f *installationTargetFixture) {
			f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
		}, want: dborderowner.ErrDenied, steps: fullAttempt, readback: true},
		{name: "assignment generation changed", afterConfirm: func(f *installationTargetFixture) {
			f.target.Target.Generation++
			f.target.TrustedBuildState.AssignmentGeneration = f.target.Target.Generation
		}, want: dborderowner.ErrDenied, steps: fullAttempt, readback: true},
		{name: "assignment is withdrawn", afterConfirm: func(f *installationTargetFixture) {
			f.targetErr = status.Error(codes.PermissionDenied, "withdrawn")
		}, want: dborderowner.ErrDenied, steps: fullAttempt, readback: true},
		{name: "target authority became unavailable", afterConfirm: func(f *installationTargetFixture) {
			f.targetErr = status.Error(codes.Unavailable, "target unavailable")
		}, want: dborderowner.ErrUnavailable, steps: fullAttempt, readback: true},
		{name: "federation observation expired", afterConfirm: func(f *installationTargetFixture) {
			f.target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Minute))
		}, want: dborderowner.ErrDenied, steps: fullAttempt, readback: true},
		{name: "registration context canceled", cancel: true, want: dborderowner.ErrUnavailable, steps: fullAttempt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, target, pair := registryFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			binding, err := r.observe(ctx, pair.Scope)
			if err != nil {
				t.Fatal(err)
			}
			if tc.allocation != nil {
				tc.allocation(&pair)
			}
			registrar := &installationScopeRegistrarFixture{t: t, binding: binding, pair: pair, failAt: tc.failAt, failure: tc.failure,
				afterConfirm: func() {
					if tc.afterConfirm != nil {
						tc.afterConfirm(target)
					}
					if tc.cancel {
						cancel()
					}
				}}
			if !tc.noApproval {
				registrar.approval = store.WALApproval{Generation: 3, Standby: "sync-replica", Primary: store.Primary{Timeline: "00000007"}}
			}
			got, err := r.enrollScope(ctx, binding, registrar)
			if !errors.Is(err, tc.want) {
				t.Fatalf("registration error = %v, want %v", err, tc.want)
			}
			if !slices.Equal(registrar.steps, tc.steps) {
				t.Fatalf("unexpected registration calls %v, want %v", registrar.steps, tc.steps)
			}
			reads := []string{"target"}
			if tc.readback {
				reads = append(reads, "target")
			}
			if !slices.Equal(target.calls, reads) {
				t.Fatalf("unexpected target reads %v, want %v", target.calls, reads)
			}
			if tc.want == nil {
				if got != (ConfirmedScopeEnrollment{Enrollment: pair, Binding: binding, Approval: registrar.approval}) || !time.Now().Before(got.Binding.ExpiresAt) {
					t.Fatalf("lost verified enrollment or observation %+v", got)
				}
			} else if got != (ConfirmedScopeEnrollment{}) {
				t.Fatalf("returned an enrollment on failed confirmation: %+v", got)
			}
		})
	}
}

type installationScopeRegistrarFixture struct {
	approval     store.WALApproval
	t            *testing.T
	binding      InstallationScopeBinding
	pair         dborderowner.ScopeEnrollment
	steps        []string
	failAt       string
	failure      error
	afterConfirm func()
}

func (f *installationScopeRegistrarFixture) Allocate(_ context.Context, asked dborderowner.Scope) (dborderowner.ScopeEnrollment, error) {
	f.t.Helper()
	if asked != f.binding.Scope {
		f.t.Fatalf("allocation requested for another scope: %+v", asked)
	}
	return f.pair, f.step("allocate")
}

func (f *installationScopeRegistrarFixture) Enroll(_ context.Context, pair dborderowner.ScopeEnrollment, proof []byte) error {
	f.t.Helper()
	f.checkEvidence(pair, proof)
	return f.step("enroll")
}

func (f *installationScopeRegistrarFixture) ConfirmEnrolled(_ context.Context, pair dborderowner.ScopeEnrollment, proof []byte) (store.WALApproval, error) {
	f.t.Helper()
	f.checkEvidence(pair, proof)
	f.afterConfirm()
	return f.approval, f.step("confirm")
}

func (f *installationScopeRegistrarFixture) checkEvidence(pair dborderowner.ScopeEnrollment, proof []byte) {
	f.t.Helper()
	want, err := f.binding.evidence(f.pair)
	if err != nil || pair != f.pair || !bytes.Equal(want, proof) {
		f.t.Fatalf("registry received a pair or proof outside the original observation: %+v, %v", pair, err)
	}
}

func (f *installationScopeRegistrarFixture) step(name string) error {
	f.steps = append(f.steps, name)
	if name == f.failAt {
		return f.failure
	}
	return nil
}
