// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package issuercontrol

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type reconcileAPI struct {
	pull    func(context.Context) ([]AssignmentIntent, error)
	recheck func(context.Context, AssignmentRef) (AssignmentPermit, error)
	report  func(context.Context, AssignmentResult) error
}

func (a reconcileAPI) Pull(ctx context.Context) ([]AssignmentIntent, error) {
	return a.pull(ctx)
}

func (a reconcileAPI) Recheck(ctx context.Context, ref AssignmentRef) (AssignmentPermit, error) {
	return a.recheck(ctx, ref)
}

func (a reconcileAPI) Report(ctx context.Context, result AssignmentResult) error {
	return a.report(ctx, result)
}

type reconcileEffects struct {
	ensure func(context.Context, *kubeobserve.ManagedHTTPSRoute, func(context.Context) error) (string, error)
	retire func(context.Context, *kubeobserve.ManagedHTTPSRoute, string, func(context.Context) error) error
}

func (e reconcileEffects) Ensure(ctx context.Context, route *kubeobserve.ManagedHTTPSRoute, check func(context.Context) error) (string, error) {
	return e.ensure(ctx, route, check)
}

func (e reconcileEffects) RetireAssigned(ctx context.Context, route *kubeobserve.ManagedHTTPSRoute, uid string, check func(context.Context) error) error {
	return e.retire(ctx, route, uid, check)
}

func reconcileConfig(api AssignmentAPI, effects AssignmentEffects) ReconcilerConfig {
	profile := kubeobserve.ManagedHTTPSProfile{
		InstallationID: assignmentTestInstallation, ClusterID: assignmentTestCluster,
		GatewayClass:         kubeobserve.RouteReferenceObject{Name: "envoy", UID: "a7abf8c8-1683-462b-9ae2-738a0d031903"},
		CertificateRequester: kubeobserve.RouteReferenceObject{Namespace: "prt-cert-manager", Name: "cert-manager", UID: "a7abf8c8-1683-462b-9ae2-738a0d031902"},
		ControllerName:       "gateway.envoyproxy.io/prt-envoy", EnvoyNamespace: "prt-envoy", ClusterDomain: "cluster.local",
		VaultOrigin: "https://openbao.prt-openbao.svc.cluster.local:8200", VaultPKIMount: kubeobserve.ManagedHTTPSVaultPKIMount,
		VaultAuthMount: kubeobserve.ManagedHTTPSVaultAuthMount,
	}
	return ReconcilerConfig{
		InstallationID: assignmentTestInstallation, ClusterID: assignmentTestCluster, Timeout: MaxAssignmentAttempt,
		API: api, Effects: effects,
		ResolveProfile: func(ctx context.Context) (kubeobserve.ManagedHTTPSProfile, error) { return profile, ctx.Err() },
		ConfirmProfile: func(ctx context.Context, _ *kubeobserve.ManagedHTTPSRoute, _ bool) error { return ctx.Err() },
		VerifyWorkload: func(ctx context.Context, _ *kubeobserve.ManagedHTTPSRoute) error { return ctx.Err() },
	}
}

func openReconciler(t *testing.T, cfg ReconcilerConfig) *Reconciler {
	t.Helper()
	r, err := NewReconciler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func reconcilePermit(ctx context.Context, ref AssignmentRef) (AssignmentPermit, error) {
	return AssignmentPermit{Ref: ref, ValidUntil: time.Now().UTC().Add(8 * time.Second)}, ctx.Err()
}

func TestReconcilerWaitsForCentralIoriWithoutOtherEffects(t *testing.T) {
	unavailable := errors.New("Iori API unavailable")
	for _, tc := range []struct {
		name    string
		intents []AssignmentIntent
		err     error
	}{
		{"unavailable Iori API", nil, unavailable},
		{"empty accepted backlog", []AssignmentIntent{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := reconcileAPI{pull: func(context.Context) ([]AssignmentIntent, error) { return tc.intents, tc.err }}
			cfg := reconcileConfig(api, reconcileEffects{})
			cfg.ResolveProfile = func(context.Context) (kubeobserve.ManagedHTTPSProfile, error) {
				t.Error("issuer contacted a provider before an assignment was authorized")
				return kubeobserve.ManagedHTTPSProfile{}, nil
			}
			if err := openReconciler(t, cfg).pull(t.Context()); !errors.Is(err, tc.err) {
				t.Fatalf("unexpected result of waiting for Iori: %v", err)
			}
		})
	}
}

func TestReconcilerBacksOffWhenTheCentralAPIHasNotStarted(t *testing.T) {
	pulls := make(chan struct{}, 2)
	cfg := reconcileConfig(reconcileAPI{pull: func(context.Context) ([]AssignmentIntent, error) {
		select {
		case pulls <- struct{}{}:
		default:
		}
		return nil, errors.New("Iori API unavailable")
	}}, reconcileEffects{})
	r := openReconciler(t, cfg)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- r.Run(ctx) }()
	select {
	case <-pulls:
	case <-ctx.Done():
		t.Fatal("reconciler did not poll after starting")
	}
	select {
	case <-pulls:
		t.Fatal("unavailable Iori caused an immediate repeated poll")
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
}

func TestReconcilerRechecksBeforeEveryEffectAndRejectsDrift(t *testing.T) {
	const effectCount = 3
	for stopAt := range effectCount + 3 {
		intent := assignmentTestIntent(t, AssignmentEnsure)
		var rechecks, mutations, reports int
		cfg := reconcileConfig(reconcileAPI{
			pull: func(ctx context.Context) ([]AssignmentIntent, error) { return []AssignmentIntent{intent}, ctx.Err() },
			recheck: func(ctx context.Context, ref AssignmentRef) (AssignmentPermit, error) {
				rechecks++
				if rechecks == stopAt {
					ref.ID = "withdrawn-assignment"
				}
				return reconcilePermit(ctx, ref)
			},
			report: func(ctx context.Context, result AssignmentResult) error {
				reports++
				if err := result.ValidateFor(intent); err != nil {
					t.Error(err)
				}
				return ctx.Err()
			},
		}, reconcileEffects{ensure: func(ctx context.Context, _ *kubeobserve.ManagedHTTPSRoute, check func(context.Context) error) (string, error) {
			for range effectCount {
				if err := check(ctx); err != nil {
					return "", err
				}
				mutations++
				if rechecks != 1+mutations {
					t.Error("provider effect did not use a newly authorized reference")
				}
			}
			return assignmentTestIssuerUID, nil
		}})
		r := openReconciler(t, cfg)
		if err := r.pull(t.Context()); err != nil {
			t.Fatal(err)
		}
		wantWrites, wantReports := max(stopAt-2, 0), 0
		if stopAt == 0 {
			wantWrites, wantReports = effectCount, 1
		}
		if mutations != wantWrites || reports != wantReports {
			t.Fatalf("after recheck %d: performed %d writes and %d reports, want %d and %d",
				stopAt, mutations, reports, wantWrites, wantReports)
		}
	}
}

func TestReconcilerWriteDeadlineNeverOutlastsLatestPermit(t *testing.T) {
	intent := assignmentTestIntent(t, AssignmentEnsure)
	var original time.Time
	var rechecks int
	cfg := reconcileConfig(reconcileAPI{
		recheck: func(ctx context.Context, ref AssignmentRef) (AssignmentPermit, error) {
			rechecks++
			permit, err := reconcilePermit(ctx, ref)
			if rechecks == 1 {
				original = permit.ValidUntil
			} else {
				permit.ValidUntil = original.Add(-time.Second)
			}
			return permit, err
		},
	}, reconcileEffects{ensure: func(ctx context.Context, _ *kubeobserve.ManagedHTTPSRoute, check func(context.Context) error) (string, error) {
		if deadline, _ := ctx.Deadline(); !deadline.Equal(original) {
			t.Error("effect attempt outlasts the initial permit")
		}
		err := check(ctx)
		if !errors.Is(err, ErrInvalidAssignment) {
			t.Error("a shorter fresh permit was treated as authority for the entire write context")
		}
		return "", err
	}})
	if err := openReconciler(t, cfg).apply(t.Context(), intent); !errors.Is(err, ErrInvalidAssignment) {
		t.Fatalf("shortened deadline continued to a provider effect: %v", err)
	}
}

func TestReconcilerRejectsAChangedLocalWorkloadBeforePlatformEnrollment(t *testing.T) {
	intent := assignmentTestIntent(t, AssignmentEnsure)
	changed := errors.New("local workload lifetime changed")
	cfg := reconcileConfig(reconcileAPI{recheck: reconcilePermit},
		reconcileEffects{ensure: func(ctx context.Context, _ *kubeobserve.ManagedHTTPSRoute, check func(context.Context) error) (string, error) {
			if err := check(ctx); err != nil {
				return "", err
			}
			t.Error("changed workload authorized an effect")
			return assignmentTestIssuerUID, nil
		}})
	cfg.VerifyWorkload = func(context.Context, *kubeobserve.ManagedHTTPSRoute) error { return changed }
	cfg.ConfirmProfile = func(context.Context, *kubeobserve.ManagedHTTPSRoute, bool) error {
		t.Error("changed workload enrolled the platform")
		return nil
	}
	if err := openReconciler(t, cfg).apply(t.Context(), intent); !errors.Is(err, changed) {
		t.Fatalf("changed workload reached the new enrollment: %v", err)
	}
}

func TestReconcilerRestartsFromCentralBacklogAfterLostReport(t *testing.T) {
	intent := assignmentTestIntent(t, AssignmentEnsure)
	var reports, mutations int
	var journalUID string
	cfg := reconcileConfig(reconcileAPI{
		pull:    func(ctx context.Context) ([]AssignmentIntent, error) { return []AssignmentIntent{intent}, ctx.Err() },
		recheck: reconcilePermit,
		report: func(ctx context.Context, result AssignmentResult) error {
			reports++
			if err := result.ValidateFor(intent); err != nil || result.IssuerUID != journalUID {
				t.Errorf("report lost the exact provider identity: %v", err)
				return ErrInvalidAssignment
			}
			if reports == 1 {
				return errors.New("central acknowledgement failed")
			}
			return ctx.Err()
		},
	}, reconcileEffects{ensure: func(ctx context.Context, _ *kubeobserve.ManagedHTTPSRoute, check func(context.Context) error) (string, error) {
		if err := check(ctx); err != nil {
			return "", err
		}
		if journalUID == "" {
			journalUID = assignmentTestIssuerUID
			mutations++
		}
		return journalUID, nil
	}})
	for range 2 {
		if err := openReconciler(t, cfg).pull(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if reports != 2 || mutations != 1 {
		t.Fatalf("resuming a durable assignment made %d reports and %d writes", reports, mutations)
	}
}

func TestReconcilerRetiresOnlyTheExplicitOldIssuer(t *testing.T) {
	intent := assignmentTestIntent(t, AssignmentRetire)
	var mutations int
	cfg := reconcileConfig(reconcileAPI{
		recheck: reconcilePermit,
		report:  func(ctx context.Context, result AssignmentResult) error { return result.ValidateFor(intent) },
	}, reconcileEffects{retire: func(ctx context.Context, route *kubeobserve.ManagedHTTPSRoute, oldUID string, check func(context.Context) error) error {
		if oldUID != assignmentTestIssuerUID || route.IssuerTarget().Deployment != intent.Target.Deployment {
			t.Error("retirement did not pin the old Issuer and Deployment UIDs")
		}
		if err := check(ctx); err != nil {
			return err
		}
		mutations++
		return nil
	}})
	cfg.VerifyWorkload = func(context.Context, *kubeobserve.ManagedHTTPSRoute) error {
		t.Error("retirement unexpectedly depended on the old workload still running")
		return ErrInvalidAssignment
	}
	if err := openReconciler(t, cfg).apply(t.Context(), intent); err != nil || mutations != 1 {
		t.Fatalf("authorized retirement did not perform one effect: writes=%d, error=%v", mutations, err)
	}
}
