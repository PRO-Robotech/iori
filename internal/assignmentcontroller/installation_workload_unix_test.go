//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstallationWorkloadReportsPendingWithoutEvidence(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	reports := 0
	f.template.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
		reports++
		report := request.GetReport()
		if request.GetEnvironmentId() != f.enrollment.Address.EnvironmentID || report.GetAssignmentGeneration() != 1 ||
			report.GetSpecRevision() != 1 || report.GetSequence() != 1 || len(report.GetComponents()) != 1 {
			t.Fatalf("first installation status was not bound to the activated declaration: %v", request)
		}
		row := report.GetComponents()[0]
		if row.GetComponentId() != "worker" || row.GetState() != "pending" || len(row.GetReadyInstances()) != 0 || row.GetRoute() != nil ||
			len(report.GetDiagnostics()) != 1 || report.GetDiagnostics()[0].GetStage() != "verify_instances" {
			t.Fatalf("installation claimed evidence without an observer: %v", report)
		}
		now := time.Now().UTC().Truncate(time.Millisecond)
		result, err := statusevidence.Evaluate(t.Context(), nil, statusevidence.Query{
			Address: store.Address(f.enrollment.Address), Spec: f.live.GetCurrent(), DesiredRevision: 1,
			InitialWorkloadPlacement: true, Now: now,
		}, report)
		if err != nil || result.Complete || result.Terminal || result.Observation == nil {
			t.Fatalf("service evidence contract rejected protected pending status: result=%+v error=%v", result, err)
		}
		return statusReply(t, f.fixture, request, now, store.ResultAccepted, nil), nil
	})
	f.open()
	f.poll(nil)
	if reports != 1 || len(f.reports) != 1 || f.posts.Load() != 1 {
		t.Fatalf("expected one pending observation after native creation and activation: status reports=%d, barriers=%d, creates=%d",
			reports, len(f.reports), f.posts.Load())
	}
}

func TestInstallationWorkloadReportsReadyAndReplaysAfterRestart(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	observer := installationStatusFixture(f)
	var original *ioriv1.ReportStatusRequest
	var originalKey string
	attempts := 0
	reporter := statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, key string) (*operation.Operation, error) {
		attempts++
		if original == nil {
			report := request.GetReport()
			row := routedReportComponent(t, report, "worker")
			if report.GetSequence() != 1 || report.GetAssignmentGeneration() != 1 || report.GetSpecRevision() != 1 ||
				!report.GetObservedAt().AsTime().Equal(observer.at) || row.GetState() != "ready" || row.GetRoute() != nil ||
				len(row.GetReadyInstances()) != 1 || row.GetReadyInstances()[0].GetInstanceId() != "installation-pod" ||
				len(report.GetDiagnostics()) != 0 {
				t.Fatalf("unexpected ready report: %v", report)
			}
			if !f.owners[0].open || len(f.reports) != 1 || f.record().Object.UID != "deployment-a" {
				t.Fatal("observation escaped the native receipt or activation boundary")
			}
			original, originalKey = proto.CloneOf(request), key
			return nil, errTransportLost
		}
		if key != originalKey || !proto.Equal(request, original) {
			t.Fatal("restart did not reuse the frozen status intent")
		}
		return statusReply(t, f.fixture, request, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
	})
	f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) {
		prepared.StatusReporter = reporter
		prepared.Status = &InstallationWorkloadStatus{Observer: observer, Readback: observer}
	}
	f.open()
	f.poll(errTransportLost)
	observer.beginErr = errOrdinaryStatusEvidence
	f.restart()
	f.open()
	f.controller.Poll(t.Context(), func(event Event) { t.Fatalf("unexpected resume event: %+v", event) })
	if attempts != 2 || observer.begins != 1 || observer.finishes != 1 || observer.reads != 1 || f.posts.Load() != 1 {
		t.Fatalf("restart resampled or recreated the slot: attempts=%d, begins=%d, finishes=%d, reads=%d, creates=%d",
			attempts, observer.begins, observer.finishes, observer.reads, f.posts.Load())
	}
	owner := f.enrollment.Owners[0]
	if query := observer.query; query.InstallationID != owner.InstallationID || query.TargetID != owner.Target.TargetID ||
		query.ComponentID != owner.OrdinaryWorkloadComponentID || query.Scope.Address != store.Address(owner.Address) ||
		query.Scope.AssignmentGeneration != 1 || query.Scope.SpecRevision != 1 || query.Scope.ProtectedTargetsDigest != f.live.ProtectedTargetsDigest {
		t.Fatalf("observer received another scope: %+v", query)
	}
}

func TestInstallationWorkloadNeverInitializesStatusFromAnActiveAssignment(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.poll(nil)
	f.restart()
	observer := installationStatusFixture(f)
	f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) {
		prepared.Status = &InstallationWorkloadStatus{Observer: observer, Readback: observer}
		prepared.StatusReporter = statusReportFunc(func(context.Context, *ioriv1.ReportStatusRequest, string) (*operation.Operation, error) {
			t.Fatal("active assignment without a protected status cursor submitted a report")
			return nil, nil
		})
	}
	f.open()
	f.poll(errStatusRecovery)
	if observer.begins != 0 || len(f.reports) != 1 || f.posts.Load() != 1 {
		t.Fatal("recovery without a status cursor sampled, reactivated or recreated the workload")
	}
}

func TestInstallationWorkloadRefusesUnverifiedOrWithdrawnEvidence(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*installationWorkloadFixture, *ordinaryStatusFixture)
		want   error
		posts  int
	}{
		{"observer unavailable", func(_ *installationWorkloadFixture, observer *ordinaryStatusFixture) {
			observer.beginErr = errOrdinaryStatusEvidence
		}, errOrdinaryStatusEvidence, 1},
		{"different Deployment lifetime", func(_ *installationWorkloadFixture, observer *ordinaryStatusFixture) {
			mutate := observer.changeFacts
			observer.changeFacts = func(input *effectreadback.NativeWorkloadSnapshotInput) {
				mutate(input)
				input.Instances[0].WorkloadUID = "foreign-deployment"
			}
		}, errOrdinaryStatusEvidence, 1},
		{"different assignment generation", func(f *installationWorkloadFixture, observer *ordinaryStatusFixture) {
			observer.changeSnapshot = func(_ *effectreadback.WorkloadSnapshot) {
				f.live.Target.Generation++
				f.live.TrustedBuildState.AssignmentGeneration++
			}
		}, errTargetChanged, 0},
		{"different declaration revision", func(f *installationWorkloadFixture, observer *ordinaryStatusFixture) {
			observer.changeSnapshot = func(_ *effectreadback.WorkloadSnapshot) {
				f.setRevision(2)
				f.live.Target.Mode = activeMode
			}
		}, errTargetChanged, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newInstallationWorkloadFixture(t)
			observer := installationStatusFixture(f)
			test.change(f, observer)
			attempts := 0
			f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) {
				prepared.Status = &InstallationWorkloadStatus{Observer: observer, Readback: observer}
				prepared.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
					attempts++
					report := request.GetReport()
					row := routedReportComponent(t, report, "worker")
					if row.GetState() != "pending" || len(row.GetReadyInstances()) != 0 || len(report.GetDiagnostics()) != 1 {
						t.Fatalf("unverified evidence was reported: %v", report)
					}
					return statusReply(t, f.fixture, request, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
				})
			}
			f.open()
			f.poll(test.want)
			if attempts != test.posts || observer.begins != 1 {
				t.Fatalf("native observation crossed the wrong reporting boundary: posts=%d, begins=%d", attempts, observer.begins)
			}
		})
	}
}

func installationStatusFixture(f *installationWorkloadFixture) *ordinaryStatusFixture {
	return &ordinaryStatusFixture{fixture: f.fixture, instanceIDs: []string{"installation-pod"},
		changeFacts: func(input *effectreadback.NativeWorkloadSnapshotInput) {
			input.ClusterID, input.NamespaceUID = f.identity.ClusterID, string(f.identity.NamespaceUID)
			instance := &input.Instances[0]
			instance.Backend.ClusterID, instance.Backend.NamespaceUID = input.ClusterID, input.NamespaceUID
			instance.WorkloadUID = "deployment-a"
			instance.ImageDigest = testWorkloadDigest("b")
		},
	}
}

func TestInstallationWorkloadFactoryCreatesBeforeOwnerReadAndResumes(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.setRevision(0)
	f.controller.Poll(t.Context(), func(event Event) { t.Fatalf("event at g1/r0: %+v", event) })
	if f.provisions != 0 || f.builds.Load() != 0 || f.posts.Load() != 0 || f.ownerReads != 0 {
		t.Fatal("assignment without a revision reached the factory or its native slot")
	}

	f.setRevision(1)
	f.ownerUID = "wrong-deployment"
	f.poll(errOwnerResponse)
	if f.provisions != 1 || f.builds.Load() != 1 || f.releases.Load() != 1 || f.posts.Load() != 1 || f.ownerReads != 1 || len(f.reports) != 0 {
		t.Fatalf("first dispatch: provisions=%d builds=%d closes=%d creates=%d reads=%d reports=%d",
			f.provisions, f.builds.Load(), f.releases.Load(), f.posts.Load(), f.ownerReads, len(f.reports))
	}
	if err := f.lastAuthorize(t.Context()); !errors.Is(err, context.Canceled) {
		t.Fatalf("setup authority survived its invocation: %v", err)
	}
	f.ownerUID = "deployment-a"
	f.restart()
	f.open()
	f.poll(nil)
	receipt := f.record()
	if receipt.Object == nil || receipt.Object.UID != "deployment-a" || f.posts.Load() != 1 || len(f.reports) != 1 ||
		f.releases.Load() != 2 || !f.owners[0].open {
		t.Fatalf("restart did not recover the original UID and open: %+v", receipt)
	}

	if _, err := ReadPreparedWorkloadCreate(t.Context(), f.directory, receipt.Prepared.Key); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("committed native UID left a usable CREATE receipt: %v", err)
	}
	f.restart()
	f.template.ActiveRevision = func(_ context.Context, _ *ioriv1.ControllerTarget, enrollment Enrollment) error {
		if enrollment.Binding != receipt.Basis.Binding || enrollment.Address != f.enrollment.Address {
			t.Fatalf("active binding drifted from the first native creation: %+v", enrollment)
		}
		f.activeEffects++
		return nil
	}
	f.open()
	f.controller.Poll(t.Context(), func(event Event) { t.Fatalf("unexpected replay event: %+v", event) })
	if f.provisions != 2 || f.builds.Load() != 3 || f.releases.Load() != 3 || f.activeEffects != 1 || f.posts.Load() != 1 || len(f.reports) != 1 {
		t.Fatalf("active receipt replay: provisions=%d builds=%d closes=%d effects=%d creates=%d reports=%d",
			f.provisions, f.builds.Load(), f.releases.Load(), f.activeEffects, f.posts.Load(), len(f.reports))
	}
}

func TestInstallationWorkloadFactoryRefusesStaleSetupAndMismatchedBinding(t *testing.T) {
	denied := status.Error(codes.NotFound, "Project grant revoked")
	for _, test := range []struct {
		name                       string
		change                     func(*installationWorkloadFixture)
		want                       error
		provisions, builds, closes int
	}{
		{name: "other installed controller", change: func(f *installationWorkloadFixture) {
			f.reader.controller = "other-controller"
		}, want: errInstallationEnrollment},
		{name: "revoked before initial setup", change: func(f *installationWorkloadFixture) {
			f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) { return nil, denied }
		}, want: denied},
		{name: "different normalized declaration", change: func(f *installationWorkloadFixture) {
			f.live.Current.SpecDigest = testWorkloadDigest("e")
		}, want: errTargetChanged},
		{name: "active without initial slot receipt", change: func(f *installationWorkloadFixture) {
			f.live.Target.Mode = activeMode
		}, want: workloadfence.ErrUnavailable},
		{name: "grant lost between authorized setup writes", change: func(f *installationWorkloadFixture) {
			f.beforeSetupCheck = func() {
				f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) { return nil, denied }
			}
		}, want: denied, provisions: 1},
		{name: "revision advanced before next setup write", change: func(f *installationWorkloadFixture) {
			f.beforeSetupCheck = func() { f.setRevision(2) }
		}, want: errTargetChanged, provisions: 1},
		{name: "retirements appeared before setup write", change: func(f *installationWorkloadFixture) {
			f.beforeSetupCheck = func() { f.live.MoreWorkloadRetirements = true }
		}, want: errTargetChanged, provisions: 1},
		{name: "different owner ControllerID", change: func(f *installationWorkloadFixture) {
			f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) { prepared.Owner.ControllerID = "other-controller" }
		}, want: errInstallationEnrollment, provisions: 1, builds: 1, closes: 1},
		{name: "different protected slot target", change: func(f *installationWorkloadFixture) {
			f.editEnrollment = func(prepared *InstallationWorkloadEnrollment) { prepared.Slot.TargetID = "other-target" }
		}, want: errInitialSlotEnrollment, provisions: 1, builds: 1, closes: 1},
		{name: "different ServiceAccount lifetime", change: func(f *installationWorkloadFixture) {
			f.identity.ServiceAccountUID = "foreign-sa"
		}, want: errInitialSlotEnrollment, provisions: 1, builds: 1, closes: 1},
		{name: "revoked while building exact owner", change: func(f *installationWorkloadFixture) {
			f.editEnrollment = func(*InstallationWorkloadEnrollment) {
				f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) { return nil, denied }
			}
		}, want: denied, provisions: 1, builds: 1, closes: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newInstallationWorkloadFixture(t)
			f.open()
			test.change(f)
			f.poll(test.want)
			f.noEffects()
			if f.provisions != test.provisions || int(f.builds.Load()) != test.builds || int(f.releases.Load()) != test.closes || f.posts.Load() != 0 || f.ownerReads != 0 {
				t.Fatalf("provisions=%d builds=%d closes=%d deployments=%d owner reads=%d",
					f.provisions, f.builds.Load(), f.releases.Load(), f.posts.Load(), f.ownerReads)
			}
		})
	}
}

func TestInstallationWorkloadFactoryUnconfirmedCreateStaysClosedAfterRestart(t *testing.T) {
	f := installationWorkloadForSlot(newSlotControllerFixture(t, slotControllerOptions{loseResponse: true, installationName: true}))
	f.open()
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	original := f.record()
	f.restart()
	f.open()
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	record := f.record()
	if record.Object != nil || !record.Dispatched || record.Intent != original.Intent ||
		f.posts.Load() != 1 || f.ownerReads != 0 || f.releases.Load() != 2 {
		t.Fatalf("unconfirmed outcome crossed the owner boundary: %+v", record)
	}
	f.noEffects()
}

func TestInstallationWorkloadFactoryRecoversLostDeploymentThroughWitness(t *testing.T) {
	f := installationWorkloadForSlot(newSlotControllerFixture(t, slotControllerOptions{loseResponse: true, installationName: true}))
	var admitted kubeobserve.UID
	f.editEnrollment = func(enrollment *InstallationWorkloadEnrollment) {
		enrollment.Slot.Witness = func(_ context.Context, prepared kubeobserve.PreparedWorkloadCreate) (kubeobserve.UID, error) {
			if record := f.record(); prepared != record.Prepared || !prepared.Valid() {
				t.Fatal("recovery did not use the exact prepared Deployment")
			}
			return admitted, nil
		}
	}
	f.open()
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	original := f.record()
	f.restart()
	f.open()
	f.poll(errRecoveryRequired)
	admitted = "different-lifetime"
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	if f.record().Object != nil || f.posts.Load() != 1 || f.ownerReads != 0 {
		t.Fatal("unconfirmed recovery advanced the owner or repeated the CREATE")
	}
	admitted = "deployment-a"
	f.poll(nil)
	record := f.record()
	if record.Object == nil || record.Object.UID != "deployment-a" || record.Intent != original.Intent ||
		f.posts.Load() != 1 || len(f.reports) != 1 {
		t.Fatal("readback of the witnessed Deployment did not resume the original assignment")
	}
}

const (
	installationDeploymentUID       = kubeobserve.UID("c405d02e-965d-4925-b6eb-388e5aacac40")
	installationDeploymentReviewUID = "2cc1081a-b955-42a6-a40b-02cc96113580"
)

func TestInstallationWorkloadFactoryRetriesDeploymentAfterExpiredClosure(t *testing.T) {
	var closed atomic.Bool
	f := installationWorkloadForSlot(newSlotControllerFixture(t, slotControllerOptions{
		installationName: true, deploymentUID: string(installationDeploymentUID),
		createStatus: func(ctx context.Context, slot *slotControllerFixture, prepared kubeobserve.PreparedWorkloadCreate) int {
			if slot.posts.Load() == 1 {
				return http.StatusGatewayTimeout
			}
			if !closed.Load() {
				t.Error("second Deployment CREATE preceded durable closure of the first preparation")
				return http.StatusInternalServerError
			}
			if err := RecordNativeCreateWitness(ctx, slot.directory, prepared, installationDeploymentReviewUID, installationDeploymentUID); err != nil {
				t.Errorf("record admission for the new Deployment: %v", err)
				return http.StatusInternalServerError
			}
			return 0
		},
	}))
	f.expectedPostsAtOwnerRead = 2
	var closedPreparation kubeobserve.PreparedWorkloadCreate
	f.useDeploymentWitness(func(ctx context.Context, prepared kubeobserve.PreparedWorkloadCreate) error {
		if prepared != f.record().Prepared || !prepared.Valid() {
			t.Fatal("closure received a preparation other than the durable Deployment dispatch")
		}
		closedPreparation = prepared
		err := CloseExpiredNativeCreate(ctx, f.directory, prepared)
		closed.Store(err == nil)
		return err
	})
	f.open()
	f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
	original := f.record()
	if !original.Dispatched || !original.Prepared.Valid() || original.Object != nil || f.stored.Load() != nil || f.posts.Load() != 1 {
		t.Fatal("gateway timeout did not leave one unconfirmed Deployment preparation")
	}
	f.restart()
	f.open()
	f.poll(errRecoveryRequired)
	if f.record() != original || closedPreparation != (kubeobserve.PreparedWorkloadCreate{}) || f.posts.Load() != 1 || f.ownerReads != 0 {
		t.Fatal("an unexpired preparation reached closure, another CREATE or the owner")
	}
	f.noEffects()

	expired := f.expireDeploymentPreparation()
	f.restart()
	f.open()
	f.poll(nil)
	next := f.record()
	if closedPreparation != expired.Prepared || !closed.Load() || f.posts.Load() != 2 || f.ownerReads != 1 || len(f.reports) != 1 || !f.owners[0].open {
		t.Fatal("the expired dispatch did not close and activate through exactly one new CREATE")
	}
	if next.Basis != expired.Basis || next.Intent.AssignmentDigest != expired.Intent.AssignmentDigest ||
		next.Intent.AuditID == expired.Intent.AuditID || next.Intent.Secret == expired.Intent.Secret ||
		next.Prepared.AuditID != next.Intent.AuditID || next.Prepared.Key.Marker == expired.Prepared.Key.Marker {
		t.Fatal("recovery did not produce a fresh attempt for the frozen Deployment basis")
	}
	if prepared := next.Prepared; !prepared.Valid() || prepared.Scope != expired.Prepared.Scope ||
		prepared.NamespaceUID != f.identity.NamespaceUID || prepared.ServiceAccountUID != f.identity.ServiceAccountUID ||
		prepared.Key.ClusterID != f.identity.ClusterID || prepared.Key.Namespace != f.identity.AccountID ||
		prepared.Key.Name != f.enrollment.Address.EnvironmentID {
		t.Fatal("the new preparation did not retain the exact protected scope and parent lifetimes")
	}
	if next.Object == nil || next.Object.UID != string(installationDeploymentUID) {
		t.Fatal("the completed journal did not pin the admitted Deployment UID")
	}
	owner := f.enrollment.Owners[0]
	p := next.Basis.Pair
	receipt, err := ReadInitialSlotReceipt(f.directory, owner.Scope, owner.OrdinaryWorkloadComponentID,
		workloadfence.Pair{Generation: p.Generation, Revision: p.Revision, TargetsDigest: p.Digest})
	if err != nil || receipt.Object.UID != string(installationDeploymentUID) ||
		receipt.Object.NamespaceUID != string(f.identity.NamespaceUID) || receipt.ServiceAccountUID != string(f.identity.ServiceAccountUID) ||
		receipt.AuditID != next.Intent.AuditID || receipt.Marker != next.Prepared.Key.Marker {
		t.Fatalf("the published Deployment receipt did not pin the new admitted lifetime: %v", err)
	}
}

func TestInstallationWorkloadFactoryKeepsExpiredDeploymentWithEvidence(t *testing.T) {
	for _, test := range []struct {
		name    string
		witness bool
		want    error
	}{
		{"positive witness without a Deployment", true, kubeobserve.ErrUnavailable},
		{"visible Deployment without a witness", false, kubeobserve.ErrWorkloadSlotOccupied},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := installationWorkloadForSlot(newSlotControllerFixture(t, slotControllerOptions{
				installationName: true,
				createStatus: func(context.Context, *slotControllerFixture, kubeobserve.PreparedWorkloadCreate) int {
					return http.StatusGatewayTimeout
				},
			}))
			closeCalls := 0
			f.useDeploymentWitness(func(ctx context.Context, prepared kubeobserve.PreparedWorkloadCreate) error {
				closeCalls++
				return CloseExpiredNativeCreate(ctx, f.directory, prepared)
			})
			f.open()
			f.poll(kubeobserve.ErrWorkloadSlotUnconfirmed)
			expired := f.expireDeploymentPreparation()
			if test.witness {
				admitted := time.Unix(expired.Prepared.ExpiresUnix-1, 0)
				if err := recordNativeCreateWitness(t.Context(), f.directory, expired.Prepared, installationDeploymentReviewUID,
					installationDeploymentUID, func() time.Time { return admitted }); err != nil {
					t.Fatal(err)
				}
			} else {
				body := strings.Replace(expired.Prepared.ObjectJSON, `"metadata":{`, `"metadata":{"uid":"deployment-a","resourceVersion":"41",`, 1)
				f.stored.Store(&body)
			}
			f.restart()
			f.open()
			f.poll(test.want)
			if f.record() != expired || f.posts.Load() != 1 || f.ownerReads != 0 || test.witness && closeCalls != 0 {
				t.Fatal("expiration changed an unresolved Deployment dispatch or reached the owner")
			}
			f.noEffects()
			if test.witness {
				if uid, err := ReadNativeCreateWitness(t.Context(), f.directory, expired.Prepared); uid != installationDeploymentUID || err != nil {
					t.Fatalf("positive witness was lost: %q, %v", uid, err)
				}
			}
		})
	}
}

func TestInstallationWorkloadFactoryReleasesOnCanceledPoll(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.controller.PollWithDiscovery(ctx,
		func(event Event) { t.Fatalf("unexpected event: %+v", event) },
		func(err error) {
			if err != nil {
				t.Fatal(err)
			}
			cancel()
		})
	if f.provisions != 1 || f.builds.Load() != 1 || f.releases.Load() != 1 || f.posts.Load() != 0 || f.ownerReads != 0 {
		t.Fatal("canceled poll retained a local owner or reached Deployment effects")
	}
}

type installationWorkloadFixture struct {
	*slotControllerFixture
	reader                   *installationDiscoveryFixture
	template                 Enrollment
	factory                  InstallationWorkloadFactory
	identity                 kubeobserve.ProfileIdentityQuery
	provisions               int
	builds                   atomic.Int32
	releases                 atomic.Int32
	activeEffects            int
	lastAuthorize            func(context.Context) error
	beforeSetupCheck         func()
	editEnrollment           func(*InstallationWorkloadEnrollment)
	expectedPostsAtOwnerRead int32
}

func newInstallationWorkloadFixture(t *testing.T) *installationWorkloadFixture {
	t.Helper()
	return installationWorkloadForSlot(newSlotControllerFixture(t, slotControllerOptions{installationName: true}))
}

func installationWorkloadForSlot(slot *slotControllerFixture) *installationWorkloadFixture {
	_, reader, template := installationControllerForSlot(slot)
	template.Owners[0].Transport = nil
	f := &installationWorkloadFixture{
		slotControllerFixture: slot, reader: reader, template: template, expectedPostsAtOwnerRead: 1,
		identity: kubeobserve.ProfileIdentityQuery{
			ClusterID: "cluster", AccountID: slot.enrollment.Address.AccountID, ApplicationID: slot.enrollment.Address.ApplicationID,
			NamespaceUID: "namespace-a", ServiceAccountUID: "sa-a",
		},
	}
	f.factory = InstallationWorkloadFactory{ProvisionIdentity: f.provision, Build: f.build}
	return f
}

func (f *installationWorkloadFixture) useDeploymentWitness(closeExpired func(context.Context, kubeobserve.PreparedWorkloadCreate) error) {
	f.editEnrollment = func(enrollment *InstallationWorkloadEnrollment) {
		enrollment.Slot.Witness = func(ctx context.Context, prepared kubeobserve.PreparedWorkloadCreate) (kubeobserve.UID, error) {
			return ReadNativeCreateWitness(ctx, f.directory, prepared)
		}
		enrollment.Slot.CloseExpired = closeExpired
	}
}

func (f *installationWorkloadFixture) expireDeploymentPreparation() initialSlotRecord {
	f.t.Helper()
	record := f.record()
	record.Prepared.ExpiresUnix = time.Now().Add(-time.Minute).Unix()
	if err := f.journal.saveInitialSlot(initialSlotPath(f.directory, f.enrollment.Address.EnvironmentID), &record); err != nil {
		f.t.Fatal(err)
	}
	return record
}

func (f *installationWorkloadFixture) open() {
	f.t.Helper()
	controller, err := NewForInstallation(f.reader, f.slotControllerFixture, f.journal, f.verifier, f.template, f.factory)
	if err != nil {
		f.t.Fatal(err)
	}
	f.controller = controller
}

func (f *installationWorkloadFixture) provision(ctx context.Context, query kubeobserve.WorkloadIdentityQuery,
	authorize func(context.Context) error,
) (kubeobserve.ProfileIdentityQuery, error) {
	f.provisions++
	f.lastAuthorize = authorize
	if query.AccountID != f.identity.AccountID || query.ApplicationID != f.identity.ApplicationID || f.live.GetTarget().GetMode() != pendingMode {
		f.t.Fatalf("provisioning for an unaccepted target: %+v", query)
	}
	if err := authorize(ctx); err != nil {
		return kubeobserve.ProfileIdentityQuery{}, err
	}
	if f.beforeSetupCheck != nil {
		f.beforeSetupCheck()
	}
	if err := authorize(ctx); err != nil {
		return kubeobserve.ProfileIdentityQuery{}, err
	}
	return f.identity, nil
}

func (f *installationWorkloadFixture) build(_ context.Context, scope ownercontrol.Scope, component string,
	identity kubeobserve.ProfileIdentityQuery,
) (InstallationWorkloadEnrollment, error) {
	f.builds.Add(1)
	owner := f.enrollment.Owners[0]
	if scope != owner.Scope || component != owner.OrdinaryWorkloadComponentID || identity != f.identity {
		f.t.Fatalf("builder received a different protected target/identity: %+v, %q, %+v", scope, component, identity)
	}
	slot := *f.enrollment.InitialWorkloadSlot
	transport := owner.Transport
	owner.Transport = installationOwnerTestTransport(func(ctx context.Context, wire []byte) ([]byte, int, error) {
		body, err := ownercontrol.Unwrap(wire, scope)
		if err != nil {
			return nil, 0, err
		}
		var request ownerRequest
		if err := json.Unmarshal(body, &request); err != nil {
			return nil, 0, err
		}
		if request.Action == "read-slot" {
			p := request.Pair
			receipt, err := ReadInitialSlotReceipt(f.directory, scope, component,
				workloadfence.Pair{Generation: p.Generation, Revision: p.Revision, TargetsDigest: p.Digest})
			if err != nil || receipt.Object.UID != f.options.deploymentUID || f.posts.Load() != f.expectedPostsAtOwnerRead {
				f.t.Fatalf("owner read before the exact durable Deployment receipt: %+v %v", receipt, err)
			}
		}
		return transport.PostStatus(ctx, wire)
	})
	prepared := InstallationWorkloadEnrollment{
		Slot: slot, Owner: owner, OwnerBinding: testWorkloadDigest("e"), Release: func() { f.releases.Add(1) },
	}
	if f.editEnrollment != nil {
		f.editEnrollment(&prepared)
	}
	return prepared, nil
}
