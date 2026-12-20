// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestNativeJobOutcomeRetainsPlacementAndSnapshotChecks(t *testing.T) {
	_, _, fixture, item := jobReadbackFixture(t)
	report := testReadScope(t, []store.FenceTarget{nativeJobOutcomeTarget})
	report.AssignmentGeneration = 1
	const controller = "sva00000000000000001"
	record := fixture.record
	record.Ticket.Key.InstallationID = "iori-mvp"
	record.Ticket.Scope.InstallationID, record.Ticket.Scope.OwnerID, record.Ticket.Scope.TargetID = "iori-mvp", "native-jobs", "native-jobs"
	record.Ticket.Pair = jobledger.Pair{Generation: 1, Revision: report.SpecRevision, TargetsDigest: report.ProtectedTargetsDigest}
	record.Ticket.ControllerID = controller
	record.Ticket.Slot.Name = jobledger.JobName(record.Ticket.Key)
	reader := &nativeJobFixtureReader{record: &record}
	selected := nativeJobOutcomeTarget
	client, err := New(Config{InstallationID: "iori-mvp", NativeJobOutcome: &NativeJobOutcomeConfig{ControllerID: controller, Reader: reader}},
		testTargetResolver(func(_ context.Context, scope statusevidence.ReadRequest) ([]TargetSelection, error) {
			return []TargetSelection{{ItemID: scope.Items[0].ID, Target: selected}}, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	request := statusevidence.ReadRequest{Scope: report, ProtectedTargets: []store.FenceTarget{nativeJobOutcomeTarget}, Items: []statusevidence.ReadItem{item}}
	got, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || len(got.Items) != 1 || got.Items[0].Result != statusevidence.Confirmed || got.Items[0].Job == nil ||
		got.Items[0].Job.JobUID != record.JobUID || !got.Items[0].Job.RuntimeImageVerified || reader.last.Key != record.Ticket.Key ||
		reader.last.ControllerID != controller || reader.last.ExecutionEvidenceRef != item.ExecutionEvidenceRef {
		t.Fatalf("native Job outcome did not survive the normal status evidence entry point: %v", err)
	}
	request.Items[0].SnapshotID = "wrong-snapshot"
	if _, err := client.ReadStatusEvidence(t.Context(), request); !errors.Is(err, errOwnerUnavailable) {
		t.Fatal("readback accepted substituted historical evidence")
	}
	request.Items[0].SnapshotID = got.Items[0].SnapshotID
	selected = store.FenceTarget{Kind: "jobs", TargetID: "other"}
	if _, err := client.ReadStatusEvidence(t.Context(), request); !errors.Is(err, errUnresolvedTarget) || reader.calls != 2 {
		t.Fatal("an uninstalled target reached the native result reader")
	}
}

type nativeJobFixtureReader struct {
	record *jobledger.OutcomeRecord
	last   jobledger.NativeJobOutcomeQuery
	calls  int
}

func (r *nativeJobFixtureReader) ReadNativeOutcome(_ context.Context, query jobledger.NativeJobOutcomeQuery) (*jobledger.OutcomeRecord, error) {
	r.last, r.calls = query, r.calls+1
	return r.record, nil
}

func (*nativeJobFixtureReader) Close() {}
