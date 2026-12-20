//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstallationManagedHTTPSRequiresAcceptedReadyWorkload(t *testing.T) {
	for _, tc := range []struct {
		name                                 string
		disabled, worker, explicit, partial  bool
		workloadErr, reportErr               error
		historical, wantReady, wantReconcile bool
	}{
		{name: "accepted ready web", wantReady: true, wantReconcile: true},
		{name: "managed HTTPS disabled", disabled: true, wantReady: true},
		{name: "worker", worker: true, wantReady: true},
		{name: "declared route", explicit: true},
		{name: "partial workload", partial: true},
		{name: "failed workload effect", workloadErr: errTransportLost, wantReady: true},
		{name: "unconfirmed status receipt", reportErr: errTransportLost, wantReady: true},
		{name: "historical status receipt", historical: true, wantReady: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInstallationWorkloadFixture(t)
			if !tc.worker {
				makeInstallationWeb(t, f, tc.explicit, tc.partial)
			}
			observer := installationStatusFixture(f)
			var applied, accepted bool
			var reconciles, observations int
			var check ManagedHTTPSCurrentCheck
			f.template.ActiveRevision = func(context.Context, *ioriv1.ControllerTarget, Enrollment) error {
				applied = true
				return tc.workloadErr
			}
			f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) {
				prepared.Status = &InstallationWorkloadStatus{Observer: observer, Readback: observer}
				prepared.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
					if !applied || (request.GetReport().GetComponents()[0].GetState() == "ready") != tc.wantReady {
						t.Fatalf("unexpected ordinary status: %v", request.GetReport())
					}
					if tc.reportErr != nil {
						return nil, tc.reportErr
					}
					result := store.ResultAccepted
					if tc.historical {
						result = store.ResultAcceptedHistory
					}
					accepted = true
					return statusReply(t, f.fixture, request, time.Now().UTC().Truncate(time.Millisecond), result, nil), nil
				})
				if tc.disabled {
					return
				}
				prepared.ManagedHTTPS = &InstallationManagedHTTPS{
					Reconcile: func(ctx context.Context, workload ManagedHTTPSWorkload, current ManagedHTTPSCurrentCheck) (kubeobserve.ManagedHTTPSObservation, error) {
						reconciles++
						owner := prepared.Owner
						expected := kubeobserve.ManagedHTTPSRevision{Generation: 1, Revision: 1, TargetsDigest: f.live.GetProtectedTargetsDigest()}
						if !accepted || !f.owners[0].open || !workload.ReadyAt.Equal(observer.at) ||
							workload.Scope != owner.Scope || workload.ComponentID != owner.OrdinaryWorkloadComponentID || workload.Revision != expected {
							t.Fatalf("HTTPS reached a different or unconfirmed ready revision: %+v", workload)
						}
						traffic := workload.Traffic
						if traffic.Revision != expected || traffic.DeploymentUID != f.options.deploymentUID ||
							traffic.NamespaceUID != string(f.identity.NamespaceUID) || traffic.ClusterID != f.identity.ClusterID ||
							len(traffic.Pods) != 1 || traffic.Pods[0] != (kubeobserve.ManagedHTTPSReadyPod{
							UID: "installation-pod", ResourceVersion: "pod-1", ContainerID: "containerd://installation-pod",
						}) {
							t.Fatalf("HTTPS lost the accepted Pod identities: %+v", traffic)
						}
						check = current
						return managedHTTPSObservedFixture(workload.Traffic), current(ctx, nil)
					},
					Observed: func(ctx context.Context, workload ManagedHTTPSWorkload, observation kubeobserve.ManagedHTTPSObservation,
						current ManagedHTTPSCurrentCheck) error {
						observations++
						if !workload.ReadyAt.Equal(observer.at) || observation.Endpoint == "" {
							t.Fatalf("missing observation for the confirmed workload: %+v, %+v", workload, observation)
						}
						return current(ctx, nil)
					},
				}
			}
			f.open()
			want := tc.workloadErr
			if want == nil {
				want = tc.reportErr
			}
			if tc.explicit {
				want = errInstallationEnrollment
			}
			f.poll(want)
			if tc.explicit && (f.provisions != 0 || applied || accepted) {
				t.Fatal("a declared route reached ordinary installation effects")
			}
			if tc.wantReconcile && (reconciles != 1 || observations != 1) ||
				!tc.wantReconcile && (reconciles != 0 || observations != 0) {
				t.Fatalf("unexpected HTTPS calls: reconciles=%d observed=%d", reconciles, observations)
			}
			if check != nil && !errors.Is(check(t.Context(), nil), context.Canceled) {
				t.Fatal("HTTPS authority outlived its reconciliation attempt")
			}
		})
	}
}

func TestInstallationManagedHTTPSRefusesStaleEffectOrObservation(t *testing.T) {
	advance := func(f *installationWorkloadFixture) {
		f.live.Target.Revision = proto.Int64(2)
		f.live.Current.Revision = 2
	}
	for _, tc := range []struct {
		name              string
		afterReport       func(*installationWorkloadFixture)
		beforeEffect      func(*installationWorkloadFixture)
		afterEffect       func(*installationWorkloadFixture)
		beforePublication func(*installationWorkloadFixture)
		effectErr         error
		wrongBackend      bool
		noTraffic         bool
		want              error
		wantReconcile     bool
		wantEffects       int
	}{
		{name: "successor before reconcile", afterReport: advance, want: errTargetChanged},
		{name: "successor before write", beforeEffect: advance, wantReconcile: true, want: errTargetChanged},
		{name: "owner closes before write", beforeEffect: func(f *installationWorkloadFixture) {
			f.owners[0].state = "closed"
		}, wantReconcile: true, want: errOwnerResponse},
		{name: "successor before publication", afterEffect: advance, wantReconcile: true, wantEffects: 1, want: errTargetChanged},
		{name: "successor during registry publication", beforePublication: advance, wantReconcile: true, wantEffects: 1, want: errTargetChanged},
		{name: "TLS probe failed", effectErr: kubeobserve.ErrManagedHTTPSPending, wantReconcile: true, wantEffects: 1, want: kubeobserve.ErrManagedHTTPSPending},
		{name: "TLS without traffic evidence", noTraffic: true, wantReconcile: true, wantEffects: 1, want: kubeobserve.ErrManagedHTTPSPending},
		{name: "wrong backend version", wrongBackend: true, wantReconcile: true, wantEffects: 1, want: kubeobserve.ErrManagedHTTPSPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInstallationWorkloadFixture(t)
			makeInstallationWeb(t, f, false, false)
			observer := installationStatusFixture(f)
			f.template.ActiveRevision = func(context.Context, *ioriv1.ControllerTarget, Enrollment) error { return nil }
			var reconciled bool
			var effects, reports int
			f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) {
				prepared.Status = &InstallationWorkloadStatus{Observer: observer, Readback: observer}
				prepared.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
					reports++
					if request.GetReport().GetComponents()[0].GetState() != "ready" {
						t.Fatalf("ordinary readiness was lost: %v", request.GetReport())
					}
					if tc.afterReport != nil {
						tc.afterReport(f)
					}
					return statusReply(t, f.fixture, request, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
				})
				prepared.ManagedHTTPS = &InstallationManagedHTTPS{
					Reconcile: func(ctx context.Context, workload ManagedHTTPSWorkload, current ManagedHTTPSCurrentCheck) (kubeobserve.ManagedHTTPSObservation, error) {
						reconciled = true
						if tc.beforeEffect != nil {
							tc.beforeEffect(f)
						}
						if err := current(ctx, nil); err != nil {
							return kubeobserve.ManagedHTTPSObservation{}, err
						}
						effects++
						if tc.afterEffect != nil {
							tc.afterEffect(f)
						}
						result := managedHTTPSObservedFixture(workload.Traffic)
						if tc.wrongBackend {
							result.Traffic.Backends[0].ResourceVersion = "wrong"
						}
						if tc.noTraffic {
							result.Traffic = nil
						}
						return result, tc.effectErr
					},
					Observed: func(ctx context.Context, _ ManagedHTTPSWorkload, _ kubeobserve.ManagedHTTPSObservation,
						current ManagedHTTPSCurrentCheck) error {
						if tc.beforePublication == nil {
							t.Fatal("published external HTTPS after a failed or revoked observation")
						}
						tc.beforePublication(f)
						return current(ctx, nil)
					},
				}
			}
			f.open()
			f.poll(tc.want)
			if reports != 1 || reconciled != tc.wantReconcile || effects != tc.wantEffects {
				t.Fatalf("external effect crossed the wrong boundary: reports=%d reconciled=%t effects=%d", reports, reconciled, effects)
			}
		})
	}
}

func TestNativeManagedHTTPSWarmRefreshReenrollsBeforeVerifiedPublication(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	makeInstallationWeb(t, f, false, false)
	observer := installationStatusFixture(f)
	f.template.ActiveRevision = func(context.Context, *ioriv1.ControllerTarget, Enrollment) error { return nil }
	var reports, effects, publications int
	f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) {
		prepared.Status = &InstallationWorkloadStatus{Observer: observer, Readback: observer}
		prepared.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
			if request.GetReport().GetComponents()[0].GetState() != "ready" {
				t.Fatal("expected an accepted ready workload receipt")
			}
			reports++
			return statusReply(t, f.fixture, request, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
		})
		prepared.ManagedHTTPS = &InstallationManagedHTTPS{
			Reconcile: func(ctx context.Context, workload ManagedHTTPSWorkload, current ManagedHTTPSCurrentCheck) (kubeobserve.ManagedHTTPSObservation, error) {
				if err := current(ctx, nil); err != nil {
					return kubeobserve.ManagedHTTPSObservation{}, err
				}
				effects++
				return managedHTTPSObservedFixture(workload.Traffic), nil
			},
			Observed: func(ctx context.Context, workload ManagedHTTPSWorkload, observation kubeobserve.ManagedHTTPSObservation,
				current ManagedHTTPSCurrentCheck) error {
				if !workload.ReadyAt.Equal(observer.at) || observation.StartedAt.Before(workload.ReadyAt) {
					t.Fatal("HTTPS publication lost the exact accepted observation")
				}
				if err := current(ctx, nil); err != nil {
					return err
				}
				publications++
				return nil
			},
		}
	}
	f.open()
	hint := targetCandidate{summary: proto.CloneOf(f.live.GetTarget()), foreign: true}
	cold := f.controller.runNativeTarget(t.Context(), time.Second, hint, false, installationScheduleTiming{}, false, func() {})
	if !cold.attempt.https.published || cold.attempt.https.pending != nil || publications != 1 || effects != 1 || reports != 1 {
		t.Fatalf("the first HTTPS publication did not complete synchronously: reports=%d effects=%d publications=%d events=%v",
			reports, effects, publications, cold.events)
	}
	hint.summary = proto.CloneOf(f.live.GetTarget())
	workloadCtx, stopWorkload := context.WithCancel(t.Context())
	warm := f.controller.runNativeTarget(workloadCtx, time.Second, hint, true, installationScheduleTiming{}, true, func() {})
	stopWorkload()
	work := warm.attempt.https.pending
	if work == nil || reports != 2 || publications != 1 || effects != 1 || f.releases.Load() != 2 || !work.workload.ReadyAt.Equal(observer.at) {
		t.Fatal("a repeated workload report ran HTTPS inline, lost its proof, or retained its owner")
	}
	expired := *work
	expired.workload.ReadyAt = time.Now().Add(-statusevidence.Freshness)
	if err := f.controller.runNativeHTTPS(t.Context(), hint, expired); !errors.Is(err, context.DeadlineExceeded) || f.builds.Load() != 2 {
		t.Fatalf("expired evidence reached owner enrollment: %v", err)
	}
	if err := f.controller.runNativeHTTPS(t.Context(), hint, *work); err != nil || effects != 2 || publications != 2 ||
		f.releases.Load() != 3 || f.builds.Load() != 3 {
		t.Fatalf("deferred HTTPS did not obtain its own current owner and confirm publication: %v", err)
	}
	f.live.Target.Revision = proto.Int64(2)
	f.live.Current.Revision = 2
	if err := f.controller.runNativeHTTPS(t.Context(), hint, *work); !errors.Is(err, errTargetChanged) || effects != 2 || publications != 2 {
		t.Fatalf("superseded HTTPS sample crossed the effect or publication boundary: %v", err)
	}
}

func TestManagedHTTPSCurrentCheckBracketsPlanAndOwnerWithFreshTargets(t *testing.T) {
	revoked := status.Error(codes.PermissionDenied, "fixture revoked the target grant")
	planFailure := errors.New("fixture could not verify the HTTPS plan")
	for _, tc := range []struct {
		name         string
		openErr      error
		ownerErr     error
		closeReadErr error
		changeFinal  func(*ioriv1.ControllerTarget)
		cancel       bool
		want         error
		steps        []string
	}{
		{name: "two independent successful checks", steps: []string{"target", "plan opening", "owner", "target", "plan closing"}},
		{name: "opening plan error", openErr: planFailure, want: planFailure, steps: []string{"target", "plan opening"}},
		{name: "owner error", ownerErr: errTransportLost, want: errTransportLost, steps: []string{"target", "plan opening", "owner"}},
		{name: "revoked after owner read", closeReadErr: revoked, want: revoked, steps: []string{"target", "plan opening", "owner", "target"}},
		{name: "declaration changes at the same revision", changeFinal: func(target *ioriv1.ControllerTarget) {
			target.Current.Spec.Components[0].ReadinessProbe.Path = "/changed"
		}, want: errTargetChanged, steps: []string{"target", "plan opening", "owner", "target"}},
		{name: "policy changes after owner read", changeFinal: func(target *ioriv1.ControllerTarget) {
			target.TrustedBuildState.Generation++
		}, want: errTargetChanged, steps: []string{"target", "plan opening", "owner", "target"}},
		{name: "canceled after owner read", cancel: true, want: context.Canceled, steps: []string{"target", "plan opening", "owner"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInstallationWorkloadFixture(t)
			makeInstallationWeb(t, f, false, false)
			f.open()
			f.poll(nil)
			enrollment, ready, err := f.controller.discoverInstallationTarget(t.Context(), f.enrollment.Address, f.live.GetTarget())
			if err != nil || !ready {
				t.Fatalf("open managed HTTPS fixture enrollment: ready=%v, %v", ready, err)
			}
			defer enrollment.releaseInstallationOwner()
			active, err := f.controller.readTarget(t.Context(), enrollment)
			if err != nil {
				t.Fatal(err)
			}
			var steps []string
			var readings, openingReads int
			read := f.reader.get
			f.reader.get = func(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
				steps = append(steps, "target")
				readings++
				if readings%2 == 0 && tc.closeReadErr != nil {
					return nil, tc.closeReadErr
				}
				target, err := read(ctx, environment)
				if err != nil {
					return nil, err
				}
				if readings%2 == 0 && tc.changeFinal != nil {
					tc.changeFinal(target)
				}
				return target, nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			transport := enrollment.Owners[0].Transport
			enrollment.Owners[0].Transport = installationOwnerTestTransport(func(ctx context.Context, raw []byte) ([]byte, int, error) {
				steps = append(steps, "owner")
				if tc.ownerErr != nil {
					return nil, 0, tc.ownerErr
				}
				body, code, err := transport.PostStatus(ctx, raw)
				if tc.cancel {
					cancel()
				}
				return body, code, err
			})
			check := func(ctx context.Context, target *ioriv1.ControllerTarget) (ManagedHTTPSPlanClosing, error) {
				steps = append(steps, "plan opening")
				openingReads = readings
				if !proto.Equal(target, active.target) {
					t.Fatal("plan opener received a different target")
				}
				if tc.openErr != nil {
					return nil, tc.openErr
				}
				// The controller's expected snapshot is private to its check.
				target.Target.Revision = proto.Int64(99)
				return func(ctx context.Context, target *ioriv1.ControllerTarget) error {
					steps = append(steps, "plan closing")
					if readings != openingReads+1 || !proto.Equal(target, active.target) {
						t.Fatal("plan closer lacked a separate fresh target")
					}
					return nil
				}, nil
			}
			if err := f.controller.checkManagedHTTPSCurrent(ctx, enrollment, active, check); !errors.Is(err, tc.want) {
				t.Fatalf("managed HTTPS check = %v, want %v", err, tc.want)
			}
			if !slices.Equal(steps, tc.steps) {
				t.Fatalf("managed HTTPS check ran %v, want %v", steps, tc.steps)
			}
			if tc.want == nil {
				steps = nil
				if err := f.controller.checkManagedHTTPSCurrent(ctx, enrollment, active, check); err != nil ||
					readings != 4 || !slices.Equal(steps, tc.steps) {
					t.Fatalf("second check reused a target or skipped owner verification: %v, %d reads, %v", err, readings, steps)
				}
			}
		})
	}
}

func makeInstallationWeb(t *testing.T, f *installationWorkloadFixture, explicit, partial bool) {
	t.Helper()
	desired := proto.CloneOf(f.live.GetCurrent().GetSpec())
	component := desired.GetComponents()[0]
	component.Kind = "web"
	component.ContainerPort = proto.Int32(8080)
	component.ReadinessProbe = &ioriv1.Probe{Path: "/ready", Port: 8080}
	if explicit {
		component.Route = &ioriv1.ExternalRef{Id: "public-route", Version: "v1"}
	}
	if partial {
		component.Replicas = proto.Int32(2)
	}
	(&ordinaryWorkloadFixture{t: t, target: f.live}).setDeclaration(desired)
}

func managedHTTPSObservedFixture(traffic kubeobserve.ManagedHTTPSTrafficBasis) kubeobserve.ManagedHTTPSObservation {
	now := time.Now()
	backend := make([]kubeobserve.ManagedHTTPSBackend, 0, len(traffic.Pods))
	for _, pod := range traffic.Pods {
		backend = append(backend, kubeobserve.ManagedHTTPSBackend{
			Pod: kubeobserve.RouteReferenceObject{Namespace: "test-account", UID: string(pod.UID)}, ResourceVersion: pod.ResourceVersion,
		})
	}
	return kubeobserve.ManagedHTTPSObservation{
		Endpoint: "https://managed.fixture.test/ready", HTTPStatus: 200,
		StartedAt: now, CompletedAt: now, CertificateNotAfter: now.Add(time.Minute),
		Traffic: &kubeobserve.ManagedHTTPSTrafficEvidence{
			Revision: traffic.Revision, ClusterID: traffic.ClusterID, DeploymentUID: traffic.DeploymentUID, NamespaceUID: traffic.NamespaceUID,
			Service: kubeobserve.RouteReferenceObject{Namespace: "test-account"}, Port: 8080, Backends: backend,
		},
	}
}
