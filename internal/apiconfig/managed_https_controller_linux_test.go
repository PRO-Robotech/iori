//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestManagedHTTPSControllerConsumesOnlyCurrentAPIStatus(t *testing.T) {
	revoked := errors.New("controller ready revision changed")
	for _, tc := range []struct {
		name               string
		readyChecksAllowed int
		changeBefore       func(*managedHTTPSRuntimeFixture)
		changeDuringPlan   func(*managedHTTPSRuntimeFixture)
		wantTargetReads    int
		want               error
	}{
		{name: "revoked before plan", readyChecksAllowed: 1, wantTargetReads: 2, want: revoked},
		{name: "no issuer status yet", readyChecksAllowed: 2, wantTargetReads: 4, want: kubeobserve.ErrManagedHTTPSPending,
			changeBefore: func(f *managedHTTPSRuntimeFixture) { f.target.ManagedHttpsIssuer = nil }},
		{name: "foreign deployment", readyChecksAllowed: 2, wantTargetReads: 3, want: workloadfence.ErrStale,
			changeBefore: func(f *managedHTTPSRuntimeFixture) { f.target.ManagedHttpsIssuer.DeploymentUid = managedHTTPSFixtureNS }},
		{name: "previous revision", readyChecksAllowed: 2, wantTargetReads: 3, want: workloadfence.ErrStale,
			changeBefore: func(f *managedHTTPSRuntimeFixture) { f.target.ManagedHttpsIssuer.Revision-- }},
		{name: "same revision with a different declaration during planning", readyChecksAllowed: 2, wantTargetReads: 4,
			changeDuringPlan: func(f *managedHTTPSRuntimeFixture) {
				f.target.Current.Spec.Components[0].ReadinessProbe.Path = "/another-path"
			}, want: workloadfence.ErrStale},
		{name: "workload identity changed before closing the plan", readyChecksAllowed: 2, wantTargetReads: 4,
			changeDuringPlan: func(f *managedHTTPSRuntimeFixture) {
				f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
			}, want: workloadfence.ErrStale},
		{name: "issuer withdrawn before closing", readyChecksAllowed: 2, wantTargetReads: 4, want: workloadfence.ErrStale,
			changeDuringPlan: func(f *managedHTTPSRuntimeFixture) { f.target.ManagedHttpsIssuer = nil }},
		{name: "issuer identity replaced", readyChecksAllowed: 2, wantTargetReads: 4, want: workloadfence.ErrStale,
			changeDuringPlan: func(f *managedHTTPSRuntimeFixture) { f.target.ManagedHttpsIssuer.IssuerUid = managedHTTPSFixtureClass }},
		{name: "revoked before Kubernetes route effects", readyChecksAllowed: 2, wantTargetReads: 6, want: revoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagedHTTPSRuntimeFixture(t)
			f.target.ManagedHttpsIssuer = &ioriv1.ManagedHTTPSIssuerStatus{
				ComponentId: "app", ClusterId: f.fence.Object.ClusterID, NamespaceUid: f.fence.Object.NamespaceUID,
				DeploymentUid: f.fence.Object.UID, ServiceAccountUid: managedHTTPSFixtureApp, IssuerUid: managedHTTPSFixtureCert,
				Generation: f.version.Generation, Revision: f.version.Revision, SpecDigest: f.target.Current.SpecDigest,
				ProtectedTargetsDigest: f.version.TargetsDigest,
			}
			if tc.changeBefore != nil {
				tc.changeBefore(f)
			}
			if _, err := f.workload.openNativeWorkloadAdmission(f.config, nil); err != nil {
				t.Fatal(err)
			}
			readyChecks := 0
			reconcile := f.workload.reconcileReadyManagedHTTPS()
			observation, err := reconcile(t.Context(), assignmentcontroller.ManagedHTTPSWorkload{
				Scope: f.scope, ComponentID: "app", Revision: f.version,
				Traffic: kubeobserve.ManagedHTTPSTrafficBasis{
					Revision: f.version, ClusterID: f.fence.Object.ClusterID, NamespaceUID: f.fence.Object.NamespaceUID,
					DeploymentUID: f.fence.Object.UID, Pods: []kubeobserve.ManagedHTTPSReadyPod{{
						UID: managedHTTPSFixtureAudit, ResourceVersion: "21", ContainerID: "containerd://fixture",
					}},
				},
			}, func(ctx context.Context, open assignmentcontroller.ManagedHTTPSPlanOpening) error {
				readyChecks++
				if readyChecks > tc.readyChecksAllowed {
					return revoked
				}
				var between func() error
				if readyChecks == 2 && tc.changeDuringPlan != nil {
					between = func() error {
						tc.changeDuringPlan(f)
						return nil
					}
				}
				return fixtureManagedHTTPSCheck(f, between)(ctx, open)
			})
			if observation.Endpoint != "" || !errors.Is(err, tc.want) || f.reads != tc.wantTargetReads {
				t.Fatalf("wrong managed HTTPS boundaries: observation=%+v error=%v target reads=%d", observation, err, f.reads)
			}
		})
	}
}

func TestManagedHTTPSJointCheckKeepsTheExactSelectionInsideTheTargetReads(t *testing.T) {
	revoked := status.Error(codes.PermissionDenied, "fixture closing target grant revoked")
	fenceFailure := errors.New("fixture closing WAL read failed")
	for _, tc := range []struct {
		name     string
		between  func(*testing.T, *managedHTTPSRuntimeFixture)
		closeErr error
		failWAL  bool
		want     error
		steps    []string
	}{
		{name: "two fresh reads around each check", steps: []string{"target", "WAL", "WAL", "verify plan", "owner", "target"}},
		{name: "same revision with another declaration", between: func(_ *testing.T, f *managedHTTPSRuntimeFixture) {
			f.target.Current.Spec.Components[0].ReadinessProbe.Path = "/elsewhere"
		}, want: workloadfence.ErrStale},
		{name: "new policy for same pair", between: func(_ *testing.T, f *managedHTTPSRuntimeFixture) {
			f.target.TrustedBuildState.Generation++
		}, want: workloadfence.ErrStale},
		{name: "project no longer matches exact address", between: func(_ *testing.T, f *managedHTTPSRuntimeFixture) {
			f.target.Target.Address.ProjectId = "other-project"
		}, want: workloadfence.ErrStale},
		{name: "workload identity revoked", between: func(_ *testing.T, f *managedHTTPSRuntimeFixture) {
			f.target.LiveWorkloadIdentity = nil
		}, want: workloadfence.ErrStale},
		{name: "valid but different workload identity", between: func(_ *testing.T, f *managedHTTPSRuntimeFixture) {
			f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
		}, want: workloadfence.ErrStale},
		{name: "different native UID in receipt", between: replaceManagedHTTPSFixtureReceiptUID, want: workloadfence.ErrStale},
		{name: "access revoked at closing target", closeErr: revoked, want: revoked},
		{name: "failed closing WAL read", failWAL: true, want: workloadfence.ErrUnavailable, steps: []string{"target", "WAL", "WAL"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newManagedHTTPSRuntimeFixture(t)
			if _, err := f.workload.openNativeWorkloadAdmission(f.config, nil); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			runtime := f.workload.managedHTTPS()
			lookup := runtime.authority.lookup
			var steps []string
			var targetReads, walReads int
			targets := lookup.targets
			lookup.targets = preparationTargetReader(func(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
				steps = append(steps, "target")
				targetReads++
				if targetReads == 2 && tc.closeErr != nil {
					return nil, tc.closeErr
				}
				return targets.GetTarget(ctx, environment)
			})
			journal := lookup.journal
			lookup.journal = managedHTTPSFixtureJournal(func(ctx context.Context, key workloadfence.Key, command string) (workloadfence.Snapshot, error) {
				steps = append(steps, "WAL")
				walReads++
				if walReads == 2 && tc.failWAL {
					return workloadfence.Snapshot{}, fenceFailure
				}
				return journal.Read(ctx, key, command)
			})
			check := fixtureManagedHTTPSCheck(f, func() error {
				steps = append(steps, "owner")
				if tc.between != nil {
					tc.between(t, f)
				}
				return nil
			})
			verify := func(ctx context.Context, selected managedHTTPSSelection) error {
				steps = append(steps, "verify plan")
				if selected.plan.IssuerPlan().Deployment != f.fence.Object {
					t.Fatal("selected a different native Deployment")
				}
				return runtime.observer.VerifyCreateWorkload(ctx, selected.plan)
			}
			verifyOnce := func() error {
				return runtime.authority.checkCurrent(ctx, f.scope, "app", f.version, check, verify)
			}
			if err := verifyOnce(); !errors.Is(err, tc.want) {
				t.Fatalf("joint validation error = %v, want %v", err, tc.want)
			}
			expected := tc.steps
			if expected == nil {
				expected = []string{"target", "WAL", "WAL", "verify plan", "owner", "target"}
			}
			if !slices.Equal(steps, expected) {
				t.Fatalf("joint validation stages = %v, want %v", steps, expected)
			}
			if tc.want == nil {
				steps = nil
				if err := verifyOnce(); err != nil || targetReads != 4 || walReads != 4 || !slices.Equal(steps, expected) {
					t.Fatalf("another guard point reused authority: %v, %d target reads, %d WAL reads, %v", err, targetReads, walReads, steps)
				}
			}
		})
	}
}

func TestManagedHTTPSJointCheckRequiresAClosingTarget(t *testing.T) {
	f := newManagedHTTPSRuntimeFixture(t)
	if _, err := f.workload.openNativeWorkloadAdmission(f.config, nil); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	runtime := f.workload.managedHTTPS()
	checkWithoutClosing := func(ctx context.Context, open assignmentcontroller.ManagedHTTPSPlanOpening) error {
		target, err := runtime.authority.lookup.targets.GetTarget(ctx, f.scope.Address.EnvironmentID)
		if err != nil {
			return err
		}
		_, err = open(ctx, target)
		return err
	}
	err := runtime.authority.checkCurrent(ctx, f.scope, "app", f.version, checkWithoutClosing,
		func(context.Context, managedHTTPSSelection) error { return nil })
	if !errors.Is(err, workloadfence.ErrUnavailable) || f.reads != 1 {
		t.Fatalf("a check without closing target passed: %v, %d target reads", err, f.reads)
	}
}

func replaceManagedHTTPSFixtureReceiptUID(t *testing.T, f *managedHTTPSRuntimeFixture) {
	t.Helper()
	path := filepath.Join(f.config.StateDirectory, f.scope.Address.EnvironmentID+"-initial-slot-receipt.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var receipt assignmentcontroller.InitialSlotReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	receipt.Native.Object.UID = managedHTTPSFixtureAudit
	if err := os.WriteFile(path, marshalManagedHTTPSFixture(t, receipt), 0600); err != nil {
		t.Fatal(err)
	}
}

// Model the controller's target bracket in these apiconfig tests. The
// controller package separately tests the actual RPCs and owner readback.
func fixtureManagedHTTPSCheck(f *managedHTTPSRuntimeFixture, between func() error) assignmentcontroller.ManagedHTTPSCurrentCheck {
	return func(ctx context.Context, open assignmentcontroller.ManagedHTTPSPlanOpening) error {
		reader := f.workload.deploymentApproval().targets
		target, err := reader.GetTarget(ctx, f.scope.Address.EnvironmentID)
		if err != nil {
			return err
		}
		var closePlan assignmentcontroller.ManagedHTTPSPlanClosing
		if open != nil {
			closePlan, err = open(ctx, target)
			if err != nil {
				return err
			}
		}
		if between != nil {
			if err := between(); err != nil {
				return err
			}
		}
		target, err = reader.GetTarget(ctx, f.scope.Address.EnvironmentID)
		if err != nil {
			return err
		}
		if closePlan != nil {
			return closePlan(ctx, target)
		}
		return nil
	}
}
