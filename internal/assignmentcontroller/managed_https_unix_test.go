//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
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
			var check func(context.Context) error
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
					Reconcile: func(ctx context.Context, workload ManagedHTTPSWorkload, current func(context.Context) error) (kubeobserve.ManagedHTTPSObservation, error) {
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
						return managedHTTPSObservedFixture(workload.Traffic), current(ctx)
					},
					Observed: func(_ context.Context, workload ManagedHTTPSWorkload, observation kubeobserve.ManagedHTTPSObservation) error {
						observations++
						if !workload.ReadyAt.Equal(observer.at) || observation.Endpoint == "" {
							t.Fatalf("missing observation for the confirmed workload: %+v, %+v", workload, observation)
						}
						return nil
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
			if check != nil && !errors.Is(check(t.Context()), context.Canceled) {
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
		name          string
		afterReport   func(*installationWorkloadFixture)
		beforeEffect  func(*installationWorkloadFixture)
		afterEffect   func(*installationWorkloadFixture)
		effectErr     error
		wrongBackend  bool
		noTraffic     bool
		want          error
		wantReconcile bool
		wantEffects   int
	}{
		{name: "successor before reconcile", afterReport: advance, want: errTargetChanged},
		{name: "successor before write", beforeEffect: advance, wantReconcile: true, want: errTargetChanged},
		{name: "owner closes before write", beforeEffect: func(f *installationWorkloadFixture) {
			f.owners[0].state = "closed"
		}, wantReconcile: true, want: errOwnerResponse},
		{name: "successor before publication", afterEffect: advance, wantReconcile: true, wantEffects: 1, want: errTargetChanged},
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
					Reconcile: func(ctx context.Context, workload ManagedHTTPSWorkload, current func(context.Context) error) (kubeobserve.ManagedHTTPSObservation, error) {
						reconciled = true
						if tc.beforeEffect != nil {
							tc.beforeEffect(f)
						}
						if err := current(ctx); err != nil {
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
					Observed: func(context.Context, ManagedHTTPSWorkload, kubeobserve.ManagedHTTPSObservation) error {
						t.Fatal("published external HTTPS after a failed or revoked observation")
						return nil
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
