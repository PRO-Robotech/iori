//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"net/http"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestAssignmentControllerReplaysJobReportAfterLostReply(t *testing.T) {
	f := newFixture(t)
	jobs := attachOpenJobs(t, f)
	const runKey = "Run.v1"
	worker := &ioriv1.ComponentSpec{ComponentId: "worker", Kind: "worker",
		Image: "registry.example/worker@" + testWorkloadDigest("d"), Replicas: proto.Int32(1)}
	definition := setJobDeclaration(t, f.live, runKey, worker)
	completedAt := time.Now().Add(-time.Second).UTC().Truncate(time.Millisecond)
	jobs.changeOutcome = func(outcome *jobOutcome) {
		outcome.CompletedAt = completedAt.Format(ownerTimeLayout)
	}
	var submitted *ioriv1.ReportStatusRequest
	var key string
	var calls int
	f.enrollment.StatusReporter = statusReportFunc(func(_ context.Context, request *ioriv1.ReportStatusRequest, requestKey string) (*operation.Operation, error) {
		t.Helper()
		calls++
		for _, owner := range f.owners {
			if !owner.open {
				t.Fatal("report escaped the complete open gate")
			}
		}
		if calls == 1 {
			newReport := request.GetReport()
			if newReport.GetAssignmentGeneration() != 1 || newReport.GetSpecRevision() != 2 ||
				newReport.GetSequence() != 1 || len(newReport.GetComponents()) != 3 {
				t.Fatalf("expected one full declaration report, got %v", request)
			}
			for _, row := range newReport.GetComponents() {
				if row.GetComponentId() == "migrate" {
					if row.GetState() != "succeeded" || row.GetRunKey() != runKey ||
						row.GetRunDefinitionDigest() != definition || row.GetExecutionEvidenceRef() == "" ||
						!row.GetCompletedAt().AsTime().Equal(completedAt) {
						t.Fatalf("report lost the confirmed terminal result: %v", row)
					}
				} else if row.GetState() != "pending" || len(row.GetReadyInstances()) != 0 || row.GetExecutionEvidenceRef() != "" {
					t.Fatalf("report invented evidence for the neighboring component: %v", row)
				}
			}
			submitted, key = proto.CloneOf(request), requestKey
			return nil, errTransportLost
		}
		if calls != 2 || !proto.Equal(submitted, request) || key == "" || requestKey != key {
			t.Fatalf("report was not replayed exactly: %v %q", request, requestKey)
		}
		return statusReply(t, f, request, time.Now().UTC().Truncate(time.Millisecond), store.ResultAccepted, nil), nil
	})

	f.restart()
	f.poll(errTransportLost)
	// The retained report can finish even while the owner cannot reproduce
	// the terminal observation during a later poll.
	jobs.settleStatus = http.StatusServiceUnavailable
	f.restart()
	f.poll(errJobUnconfirmed)
	status, err := f.journal.loadStatus(f.enrollment)
	if err != nil || status == nil || status.Sequence != 1 || status.Pending != nil ||
		calls != 2 || len(jobs.runs) != 1 || len(f.reports) != 1 {
		t.Fatalf("unexpected report or Job progression after recovery: status=%+v calls=%d err=%v", status, calls, err)
	}
}

func TestAssignmentControllerDoesNotReportSupersededJobObservation(t *testing.T) {
	f := newFixture(t)
	jobs := attachOpenJobs(t, f)
	setJobDeclaration(t, f.live, "Run.v1")
	f.enrollment.StatusReporter = statusReportFunc(func(context.Context, *ioriv1.ReportStatusRequest, string) (*operation.Operation, error) {
		t.Fatal("a superseded observation reached ReportStatus")
		return nil, nil
	})
	jobs.changeOutcome = func(outcome *jobOutcome) {
		outcome.CompletedAt = time.Now().Add(-time.Second).UTC().Truncate(time.Millisecond).Format(ownerTimeLayout)
		f.live.Current.Revision = 3
		f.live.Target.Revision = proto.Int64(3)
	}
	f.restart()
	f.poll(errTargetChanged)
	if len(jobs.runs) != 1 || len(f.reports) != 1 {
		t.Fatal("fixture did not observe exactly one terminal Job in the old revision")
	}
}
