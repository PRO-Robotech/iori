// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const jobReadPeer = "spiffe://d6.test/reader/iori"

func TestJobReadbackReturnsOriginalExecutionThroughCurrentOpenGate(t *testing.T) {
	report, target, fixture, item := jobReadbackFixture(t)
	ca := newTransportTestCA(t)
	handler, err := NewJobOwner(JobOwnerConfig{Scope: fixture.gate.Scope, ReaderURI: jobReadPeer}, fixture)
	if err != nil {
		t.Fatal(err)
	}
	owner := ownerConfigForTest(t, ca, "job-ledger", handler.ServeHTTP)
	client, err := New(Config{InstallationID: fixture.gate.Scope.InstallationID, Owners: []OwnerConfig{owner},
		Targets: []TargetBinding{{Target: target, OwnerID: owner.ID}}}, testTargetResolver(func(_ context.Context, in statusevidence.ReadRequest) ([]TargetSelection, error) {
		selections := make([]TargetSelection, len(in.Items))
		for i, item := range in.Items {
			selections[i] = TargetSelection{ItemID: item.ID, Target: target}
		}
		return selections, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	forged := item
	forged.ID, forged.ExecutionEvidenceRef = "forged", "wrong-proof"
	request := statusevidence.ReadRequest{Scope: report, ProtectedTargets: []store.FenceTarget{target}, Items: []statusevidence.ReadItem{item, forged}}
	first, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || len(first.Items) != 2 {
		t.Fatalf("job readback = %+v, %v", first, err)
	}
	read := first.Items[0]
	job := read.Job
	if read.Result != statusevidence.Confirmed || job == nil || job.JobUID != fixture.record.JobUID || !job.RuntimeImageVerified ||
		job.SourceRevision != 2 || job.SourceGeneration != 1 || job.State != "succeeded" || len(job.Bindings) != 1 ||
		job.Bindings[0].Version != "7" || !read.MeasuredAt.Equal(job.CompletedAt) || read.ReadAt.Before(read.MeasuredAt) ||
		first.Items[1].Result != statusevidence.MissingOrMismatch || first.Items[1].Job != nil {
		t.Fatalf("job readback = %+v, job = %+v, forged = %+v", read, job, first.Items[1])
	}
	repeat, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || repeat.Items[0].SnapshotID != read.SnapshotID || !repeat.Items[0].MeasuredAt.Equal(read.MeasuredAt) {
		t.Fatalf("immutable execution changed: %+v, %v", repeat, err)
	}
	request.Historical = true
	request.Scope.SpecRevision = 2
	historical, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || historical.Items[0].Result != statusevidence.Confirmed || historical.Items[0].SnapshotID != read.SnapshotID {
		t.Fatalf("historical report in the active generation: %+v, %v", historical, err)
	}
	request.Scope.SpecRevision = 1
	beforeExecution, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || beforeExecution.Items[0].Result != statusevidence.MissingOrMismatch || beforeExecution.Items[0].Job != nil {
		t.Fatalf("historical report before the execution revision: %+v, %v", beforeExecution, err)
	}
}

func TestJobReadbackRejectsForeignScopeAndChangingGate(t *testing.T) {
	report, target, fixture, item := jobReadbackFixture(t)
	scope, err := newWireScope(fixture.gate.Scope.InstallationID, report)
	if err != nil {
		t.Fatal(err)
	}
	envelope := wireRequest{Version: 1, RequestID: "request-1", Scope: scope, Items: []wireItem{{
		ItemID: item.ID, Target: target, Kind: item.Kind, Selector: jobSelector{
			ComponentID: item.ComponentID, RunKey: item.RunKey, RunDefinitionDigest: item.RunDefinitionDigest,
			ExecutionRef: item.ExecutionEvidenceRef,
		},
	}}}
	raw := workloadTestBody(t, envelope)
	ca := newTransportTestCA(t)
	for _, tc := range []struct {
		name, peer    string
		body          []byte
		open, advance bool
		want          int
		reads         int32
	}{
		{"foreign environment", jobReadPeer, bytes.Replace(raw, []byte(report.Address.EnvironmentID), []byte("ien-00000000000000002"), 1), true, false, 403, 0},
		{"different trusted URI", "spiffe://d6.test/reader/other", raw, true, false, 403, 0},
		{"closed gate", jobReadPeer, raw, false, false, 503, 0},
		{"changed during outcome read", jobReadPeer, raw, true, true, 503, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &jobReadFixture{gate: fixture.gate, record: fixture.record, advance: tc.advance}
			reader.gate.Open = tc.open
			handler, err := NewJobOwner(JobOwnerConfig{Scope: reader.gate.Scope, ReaderURI: jobReadPeer}, reader)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, workloadReadbackPath, bytes.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/json")
			request.TLS = workloadTestVerifiedPeer(t, ca, tc.peer)
			result := httptest.NewRecorder()
			handler.ServeHTTP(result, request)
			if result.Code != tc.want || reader.reads.Load() != tc.reads || strings.Contains(result.Body.String(), fixture.record.JobUID) {
				t.Fatalf("HTTP %d, reads %d, body %s", result.Code, reader.reads.Load(), result.Body)
			}
		})
	}
}

type jobReadFixture struct {
	gate             jobledger.Gate
	record           jobledger.OutcomeRecord
	reads, gateReads atomic.Int32
	advance          bool
}

func (f *jobReadFixture) ReadGate(context.Context, jobledger.Scope) (*jobledger.Gate, error) {
	gate := f.gate
	if f.gateReads.Add(1) > 1 && f.advance {
		gate.Pair.Generation++
		gate.Open = false
	}
	return &gate, nil
}

func (f *jobReadFixture) ReadOutcomes(_ context.Context, keys []jobledger.Key) ([]*jobledger.OutcomeRecord, error) {
	f.reads.Add(1)
	records := make([]*jobledger.OutcomeRecord, len(keys))
	for i, key := range keys {
		if key == f.record.Ticket.Key {
			records[i] = &f.record
		}
	}
	return records, nil
}

func jobReadbackFixture(t *testing.T) (statusevidence.Scope, store.FenceTarget, *jobReadFixture, statusevidence.ReadItem) {
	t.Helper()
	target := store.FenceTarget{Kind: "jobs", TargetID: "jobs-west"}
	report := testReadScope(t, []store.FenceTarget{target})
	scope := jobledger.Scope{InstallationID: "test-installation", OwnerID: "effect-owner", TargetID: target.TargetID, Address: report.Address}
	key := jobledger.Key{InstallationID: scope.InstallationID, Address: report.Address, ComponentID: "migration", RunKey: "r1"}
	digest := "sha256:" + strings.Repeat("1", 64)
	item := statusevidence.ReadItem{ID: "job-1", Kind: statusevidence.KindJob, ComponentID: key.ComponentID,
		RunKey: key.RunKey, RunDefinitionDigest: digest, ExecutionEvidenceRef: "terminal-proof"}
	fixture := &jobReadFixture{
		gate: jobledger.Gate{Scope: scope, Pair: jobledger.Pair{Generation: report.AssignmentGeneration, Revision: report.SpecRevision,
			TargetsDigest: report.ProtectedTargetsDigest}, Open: true, ControllerID: "current-controller"},
		record: jobledger.OutcomeRecord{
			Ticket: jobledger.Ticket{Scope: scope, Key: key, Pair: jobledger.Pair{Generation: 1, Revision: 2, TargetsDigest: digest},
				DefinitionDigest: digest, ImageDigest: digest, Slot: jobledger.Slot{ClusterID: "cluster-a", Namespace: report.Address.AccountID,
					NamespaceUID: "ns-uid", Name: jobledger.JobName(key)}},
			JobUID: "original-job-uid-2", Outcome: jobledger.TerminalOutcome{State: jobledger.Succeeded, RuntimeImageDigest: digest,
				CompletedAt: time.Now().UTC().Add(-time.Hour), ExecutionEvidenceRef: item.ExecutionEvidenceRef, OutcomeRef: "runtime-proof",
				Bindings: []jobledger.OutcomeBinding{{Kind: "secret", ID: "ise-00000000000000001", Version: "7", Slot: "TOKEN"}}},
		},
	}
	return report, target, fixture, item
}
