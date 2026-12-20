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
			Transport: job, StatusReporter: statusReporter},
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
	if _, _, err := c.reconcile(t.Context(), enrolled); !errors.Is(err, errInstallationJobEnrollment) ||
		len(f.reports) != 1 || len(job.requests) != 0 || statusReports != 0 {
		t.Fatalf("Job ran before its current federation was confirmed: %v", err)
	}
	f.live.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{ClusterId: cluster, Audience: "urn:iori:workload",
		ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))}
	if _, _, err := c.reconcile(t.Context(), enrolled); err != nil || len(f.reports) != 1 || len(job.requests) != 2 || statusReports != 1 {
		t.Fatalf("current federated Job did not start and settle: %v, requests=%d, reports=%d", err, len(job.requests), statusReports)
	}
	if start := job.requests[0]; start.Action != "start" || start.RunKey != run.GetRunKey() ||
		start.DefinitionDigest != definition || start.Pair == nil || start.Pair.Revision != 2 {
		t.Fatalf("Job dispatch differs from the accepted revision: %+v", start)
	}
	f.live.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
	if _, _, err := c.reconcile(t.Context(), enrolled); !errors.Is(err, errInstallationJobEnrollment) || len(job.requests) != 2 {
		t.Fatalf("expired federation dispatched another Job: %v", err)
	}
}
