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
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstallationJobUsesCurrentFederatedRun(t *testing.T) {
	f := newFixture(t)
	job := attachOpenJobs(t, f)
	job.owner.targetCount = 1
	job.changeOutcome = func(outcome *jobOutcome) {
		outcome.CompletedAt = time.Now().Add(-time.Second).UTC().Truncate(time.Millisecond).Format(ownerTimeLayout)
	}
	workload := f.enrollment.Owners[2]
	workload.OrdinaryWorkloadComponentID = "app"
	home := fenceproof.Address{AccountID: "installation-account"}
	workload.Address = home
	template := Enrollment{Address: home, Owners: []Owner{workload}, Binding: f.enrollment.Binding}
	f.enrollment.Owners = f.enrollment.Owners[:1]
	f.setTarget(pendingMode, 1, 2)
	run := &ioriv1.ComponentSpec{ComponentId: "migrate", Kind: "job", RunKey: proto.String("Run.v1"),
		Image: "registry.example/job@" + testWorkloadDigest("a")}
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{run}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	definition := normalized.ComponentFingerprints[run.ComponentId]
	f.live.Current = &ioriv1.SpecSnapshot{Revision: 2, NormalizationVersion: spec.Version3, Spec: normalized.Spec, SpecDigest: normalized.Digest,
		ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: run.ComponentId, Fingerprint: definition}}}
	reader := &installationDiscoveryFixture{controller: workload.ControllerID, account: home.AccountID}
	reader.get = f.GetTarget
	var statusReports int
	statusReporter := statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, _ string) (*operation.Operation, error) {
		statusReports++
		return statusReply(t, f, request, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
	})
	const cluster = "job-cluster"
	var preparations int
	var prepareErr error
	c, err := NewForInstallation(reader, f, f.journal, f.verifier, template, InstallationWorkloadFactory{
		ProvisionIdentity: func(context.Context, kubeobserve.WorkloadIdentityQuery, func(context.Context) error) (kubeobserve.ProfileIdentityQuery, error) {
			t.Fatal("Job used Deployment identity provisioning")
			return kubeobserve.ProfileIdentityQuery{}, nil
		},
		Build: func(context.Context, ownercontrol.Scope, string, kubeobserve.ProfileIdentityQuery) (InstallationWorkloadEnrollment, error) {
			t.Fatal("Job invoked the ordinary Deployment factory")
			return InstallationWorkloadEnrollment{}, nil
		},
		Job: &InstallationJobOwner{TargetID: job.owner.target.TargetID, ClusterID: cluster, Binding: testWorkloadDigest("b"),
			Transport: job, StatusReporter: statusReporter,
			Prepare: func(_ context.Context, scope ownercontrol.Scope, target *ioriv1.ControllerTarget) error {
				preparations++
				if scope != job.owner.scope || target.GetTarget().GetMode() != activeMode ||
					target.GetCurrent().GetSpec().GetComponents()[0].GetRunKey() != run.GetRunKey() ||
					target.GetCurrent().GetComponentFingerprints()[0].GetFingerprint() != definition {
					t.Fatal("plan preparation used a different run")
				}
				return prepareErr
			}},
	})
	if err != nil {
		t.Fatal(err)
	}
	address := f.enrollment.Address
	enrolled, ready, err := c.discoverInstallationTarget(t.Context(), address, proto.CloneOf(f.live.Target))
	if err != nil || !ready || enrolled.Owners[0].Scope != job.owner.scope || enrolled.Owners[0].JobComponentID != "migrate" {
		t.Fatalf("Job enrollment = %+v / %t / %v", enrolled.Owners, ready, err)
	}
	f.enrollment = enrolled
	logChecks := 0
	enrolled.reconcileWorkloadLogs = func(ctx context.Context, p workloadfence.Pair, confirm func(context.Context) error) error {
		if p.Generation != 1 || p.Revision != 2 || p.TargetsDigest != f.live.GetProtectedTargetsDigest() || confirm(ctx) != nil {
			t.Fatal("log attribution was not given the live Job revision")
		}
		logChecks++
		return errors.New("log registry unavailable")
	}
	if _, _, err := c.reconcile(t.Context(), enrolled); !errors.Is(err, errInstallationJobEnrollment) ||
		len(f.reports) != 1 || len(job.requests) != 0 || statusReports != 0 || preparations != 0 || logChecks != 0 {
		t.Fatalf("Job ran before its current federation was confirmed: %v", err)
	}
	f.live.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{ClusterId: cluster, Audience: "urn:iori:workload",
		ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))}
	prepareErr = errors.New("plan publication was unconfirmed")
	if _, _, err := c.reconcile(t.Context(), enrolled); !errors.Is(err, prepareErr) || preparations != 1 || len(job.requests) != 0 || statusReports != 0 {
		t.Fatalf("unconfirmed plan reached Start: %v", err)
	}
	prepareErr = nil
	beforeLogs := logChecks
	if _, _, err := c.reconcile(t.Context(), enrolled); err != nil || len(f.reports) != 1 || len(job.requests) != 2 || statusReports != 1 || preparations != 2 || logChecks != beforeLogs+1 {
		t.Fatalf("current federated Job did not start and settle: %v, requests=%d, reports=%d", err, len(job.requests), statusReports)
	}
	if start := job.requests[0]; start.Action != "start" || start.RunKey != run.GetRunKey() ||
		start.DefinitionDigest != definition || start.Pair == nil || start.Pair.Revision != 2 {
		t.Fatalf("Job dispatch differs from the accepted revision: %+v", start)
	}
	f.live.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
	if _, _, err := c.reconcile(t.Context(), enrolled); !errors.Is(err, errInstallationJobEnrollment) || len(job.requests) != 2 || logChecks != beforeLogs+1 {
		t.Fatalf("expired federation dispatched another Job: %v", err)
	}
}

func TestInstallationJobBindsAnOwnerOnlyWhileItsExactTargetIsCurrent(t *testing.T) {
	f := newFixture(t)
	job := attachOpenJobs(t, f)
	job.owner.targetCount = 1
	workload := f.enrollment.Owners[2]
	workload.OrdinaryWorkloadComponentID = "app"
	home := fenceproof.Address{AccountID: "installation-account"}
	workload.Address = home
	template := Enrollment{Address: home, Owners: []Owner{workload}, Binding: f.enrollment.Binding}
	f.enrollment.Owners = f.enrollment.Owners[:1]
	f.setTarget(pendingMode, 1, 2)
	run := &ioriv1.ComponentSpec{ComponentId: "migrate", Kind: "job", RunKey: proto.String("Run.v1"),
		Image: "registry.example/job@" + testWorkloadDigest("a")}
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{run}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	f.live.Current = &ioriv1.SpecSnapshot{Revision: 2, NormalizationVersion: spec.Version3, Spec: normalized.Spec, SpecDigest: normalized.Digest,
		ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: run.ComponentId, Fingerprint: normalized.ComponentFingerprints[run.ComponentId]}}}
	reader := &installationDiscoveryFixture{controller: workload.ControllerID, account: home.AccountID}
	reader.get = f.GetTarget
	var opens, releases int
	var withdrawDuringOpen bool
	controller, err := NewForInstallation(reader, f, f.journal, f.verifier, template, InstallationWorkloadFactory{
		ProvisionIdentity: func(context.Context, kubeobserve.WorkloadIdentityQuery, func(context.Context) error) (kubeobserve.ProfileIdentityQuery, error) {
			t.Fatal("Job invoked Deployment identity provisioning")
			return kubeobserve.ProfileIdentityQuery{}, nil
		},
		Build: func(context.Context, ownercontrol.Scope, string, kubeobserve.ProfileIdentityQuery) (InstallationWorkloadEnrollment, error) {
			t.Fatal("Job used the Deployment owner")
			return InstallationWorkloadEnrollment{}, nil
		},
		Job: &InstallationJobOwner{TargetID: job.owner.target.TargetID, ClusterID: "job-cluster", Binding: testWorkloadDigest("b"),
			StatusReporter: statusReportFunc(func(context.Context, *ioriv1.ReportStatusRequest, string) (*operation.Operation, error) {
				return nil, nil
			}),
			Open: func(_ context.Context, scope ownercontrol.Scope, target *ioriv1.ControllerTarget) (InstallationJobSession, error) {
				opens++
				if scope != job.owner.scope || !proto.Equal(target, f.live) || target == f.live {
					t.Fatal("dynamic Job owner received an unconfirmed or mutable target")
				}
				if withdrawDuringOpen {
					f.live.Target.Mode = "idle"
				}
				return InstallationJobSession{Transport: job, Binding: testWorkloadDigest("c"),
					ReconcileWorkloadLogs: func(context.Context, workloadfence.Pair, func(context.Context) error) error { return nil },
					Prepare:               func(context.Context, *ioriv1.ControllerTarget) error { return nil }, Release: func() { releases++ }}, nil
			}},
	})
	if err != nil {
		t.Fatal(err)
	}
	summary := proto.CloneOf(f.live.Target)
	wrong := proto.CloneOf(summary)
	wrong.Revision = proto.Int64(summary.GetRevision() + 1)
	if _, ready, err := controller.discoverInstallationTarget(t.Context(), f.enrollment.Address, wrong); err == nil || ready || opens != 0 {
		t.Fatal("stale listing opened a dynamic Job owner")
	}
	enrolled, ready, err := controller.discoverInstallationTarget(t.Context(), f.enrollment.Address, summary)
	if err != nil || !ready || opens != 1 || releases != 0 || enrolled.Owners[0].Transport != job || enrolled.Owners[0].PrepareJobPlan == nil || enrolled.reconcileWorkloadLogs == nil {
		t.Fatalf("current Job could not bind the exact session: %v", err)
	}
	enrolled.releaseInstallationOwner()
	withdrawDuringOpen = true
	if _, ready, err := controller.discoverInstallationTarget(t.Context(), f.enrollment.Address, summary); err == nil || ready || opens != 2 || releases != 2 {
		t.Fatalf("withdrawn Job retained a dynamic owner: %v", err)
	}
}
