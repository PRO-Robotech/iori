//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var errTransportLost = errors.New("test response lost")

func TestAssignmentControllerReplaysLostReportAndPartialOpening(t *testing.T) {
	f := newFixture(t)
	f.loseReport = true
	f.owners[1].loseOpen = true

	f.poll(errTransportLost)
	if f.live.GetTarget().GetMode() != activeMode || len(f.reports) != 1 || f.owners[0].openWrites != 0 {
		t.Fatal("lost report must leave all owners closed")
	}
	f.restart()
	f.poll(errTransportLost)
	if len(f.reports) != 2 || !bytes.Equal(f.reports[0], f.reports[1]) || f.keys[0] != f.keys[1] ||
		f.owners[0].openWrites != 1 || f.owners[1].openWrites != 1 || f.owners[2].openWrites != 0 {
		t.Fatal("recovery did not use the exact report before the partial opening")
	}
	f.restart()
	f.poll(nil)
	if len(f.reports) != 2 {
		t.Fatal("a confirmed activation must not be repeated")
	}
	for _, owner := range f.owners {
		if owner.closeWrites != 1 || owner.openWrites != 1 || !owner.open {
			t.Fatalf("%s repeated a close or open during recovery", owner.target.Kind)
		}
	}
	if !slices.Contains(f.owners[0].actions, "seal") || !slices.Contains(f.owners[0].actions, "settle") {
		t.Fatal("unsettled Job work was skipped")
	}
	f.setTarget(activeMode, 1, 3)
	f.poll(nil)
	if len(f.reports) != 2 {
		t.Fatal("same-generation revision submitted an activation RPC")
	}
	for _, owner := range f.owners {
		if owner.closeWrites != 2 || owner.openWrites != 2 {
			t.Fatalf("%s did not renew the barrier for the new revision", owner.target.Kind)
		}
	}
}

func TestAssignmentControllerRejectsDriftAndExpiredRecovery(t *testing.T) {
	t.Run("missing enrollment", func(t *testing.T) {
		f := newFixture(t)
		f.live.ProtectedTargets = f.live.ProtectedTargets[:2]
		f.poll(errTargetChanged)
		f.noEffects()
	})
	t.Run("active without state", func(t *testing.T) {
		f := newFixture(t)
		f.setTarget(activeMode, 1, 1)
		f.poll(errRecoveryRequired)
		f.noEffects()
	})
	t.Run("workload stale cursor", func(t *testing.T) {
		f := newFixture(t)
		f.owners[2].driftPrepare = true
		f.poll(errOwnerResponse)
		if len(f.reports) != 0 || slices.Contains(f.owners[2].actions, "advance") {
			t.Fatal("workload cursor drift reached effect mutation or report")
		}
	})
	t.Run("revision changed after activation", func(t *testing.T) {
		f := newFixture(t)
		f.driftReport = true
		f.poll(errTargetChanged)
		if len(f.reports) != 1 {
			t.Fatal("report was not submitted")
		}
		for _, owner := range f.owners {
			if owner.openWrites != 0 {
				t.Fatal("owner opened for a stale revision")
			}
		}
	})
	t.Run("attestation escaped enrolled environment", func(t *testing.T) {
		f := newFixture(t)
		f.owners[2].wrongProofAddress = true
		f.poll(fenceproof.ErrEvidenceInvalid)
		if len(f.reports) != 0 {
			t.Fatal("wrong signed address reached the private report API")
		}
	})
	t.Run("expired opening", func(t *testing.T) {
		f := newFixture(t)
		f.owners[1].loseOpen = true
		f.poll(errTransportLost)
		f.restart()
		f.controller.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
		before := len(f.owners[1].actions)
		f.poll(errExpired)
		if f.owners[0].openWrites != 1 || f.owners[1].openWrites != 1 || f.owners[2].openWrites != 0 ||
			len(f.owners[1].actions) != before || len(f.reports) != 1 {
			t.Fatal("expired partial opening attempted another mutation")
		}
	})
}

type fixture struct {
	t                *testing.T
	enrollment       Enrollment
	verifier         *fenceproof.Verifier
	controller       *Controller
	directory        string
	journal          *Journal
	live             *ioriv1.ControllerTarget
	owners           []*fakeOwner
	reports          [][]byte
	keys             []string
	loseReport       bool
	loseBeforeCommit bool
	driftReport      bool
}

func newFixture(t *testing.T, additional ...store.FenceTarget) *fixture {
	t.Helper()
	f := &fixture{t: t, directory: t.TempDir(), enrollment: Enrollment{
		Address: fenceproof.Address{AccountID: "test-account", ProjectID: "test-project",
			ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"},
		Binding: "sha256:" + strings.Repeat("a", 64),
	}}
	if err := os.Chmod(f.directory, 0700); err != nil {
		t.Fatal(err)
	}
	var keys []fenceproof.TrustedKey
	installed := append([]store.FenceTarget{{Kind: "jobs", TargetID: "test-jobs"},
		{Kind: "routes", TargetID: "test-routes"}, {Kind: "workloads", TargetID: "test-workloads"}}, additional...)
	for _, target := range installed {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		scopes := []fenceproof.Scope{{Kind: target.Kind, TargetID: target.TargetID, Mechanism: "fenced_at_owner"}}
		signer, err := fenceproof.NewSigner("barrier", target.TargetID, "key", priv, scopes)
		if err != nil {
			t.Fatal(err)
		}
		scope := ownercontrol.Scope{InstallationID: "installed", ControllerID: "controller-1", Address: f.enrollment.Address, Target: target}
		owner := &fakeOwner{t: t, target: target, signer: signer, addr: f.enrollment.Address, scope: scope, targetCount: len(installed),
			ready: time.Now().UTC().Truncate(time.Millisecond).Add(-time.Second), now: time.Now}
		f.owners = append(f.owners, owner)
		f.enrollment.Owners = append(f.enrollment.Owners, Owner{Scope: scope, Transport: owner})
		keys = append(keys, fenceproof.TrustedKey{Issuer: target.TargetID, KeyID: "key", Scopes: scopes, PublicKey: pub})
	}
	var err error
	f.verifier, err = fenceproof.NewVerifier("barrier", keys)
	if err != nil {
		t.Fatal(err)
	}
	f.setTarget(pendingMode, 1, 2)
	f.restart()
	t.Cleanup(func() { _ = f.journal.Close() })
	return f
}

func (f *fixture) restart() {
	f.t.Helper()
	if f.journal != nil {
		_ = f.journal.Close()
	}
	var err error
	f.journal, err = OpenJournal(f.directory)
	if err != nil {
		f.t.Fatal(err)
	}
	f.controller, err = New(f, f, f.journal, f.verifier, []Enrollment{f.enrollment})
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) setTarget(mode string, generation, revision int64) {
	f.t.Helper()
	a := f.enrollment.Address
	address := &ioriv1.EnvironmentAddress{AccountId: a.AccountID, ProjectId: a.ProjectID, ApplicationId: a.ApplicationID, EnvironmentId: a.EnvironmentID}
	targets, digest, ok := store.CanonicalFenceTargets(targets(f.enrollment))
	if !ok {
		f.t.Fatal("fixture inventory invalid")
	}
	f.live = &ioriv1.ControllerTarget{Target: &ioriv1.ControllerTargetSummary{Address: address,
		Mode: mode, Generation: generation, Revision: proto.Int64(revision)}, PlanState: "usable",
		ProtectedTargetsDigest: digest, Current: &ioriv1.SpecSnapshot{Revision: revision},
		TrustedBuildState: &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: generation,
			RequiredPlatforms: []string{"linux/amd64"}, TransitionOpen: proto.Bool(false)}}
	for _, item := range targets {
		f.live.ProtectedTargets = append(f.live.ProtectedTargets, &ioriv1.FenceTarget{Kind: item.Kind, TargetId: item.TargetID})
	}
}

func (f *fixture) poll(want error) {
	f.t.Helper()
	var events []Event
	f.controller.Poll(f.t.Context(), func(event Event) { events = append(events, event) })
	if len(events) != 1 || (want == nil && events[0].Err != nil) || (want != nil && !errors.Is(events[0].Err, want)) {
		f.t.Fatalf("events = %+v, wanted one event with %v", events, want)
	}
}

func (f *fixture) noEffects() {
	f.t.Helper()
	for _, owner := range f.owners {
		if len(owner.actions) != 0 {
			f.t.Fatalf("owner called before validation: %v", owner.actions)
		}
	}
	if len(f.reports) != 0 {
		f.t.Fatal("report submitted before validation")
	}
}

func (f *fixture) ListTargets(_ context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
	if request.GetProjectId() != f.enrollment.Address.ProjectID || request.GetPageToken() != "" {
		return nil, errors.New("unexpected discovery scope")
	}
	outside := proto.CloneOf(f.live.GetTarget())
	outside.Address.EnvironmentId = "ien-00000000000000002"
	return &ioriv1.ListTargetsResponse{Targets: []*ioriv1.ControllerTargetSummary{proto.CloneOf(f.live.GetTarget()), outside}}, nil
}

func (f *fixture) GetTarget(_ context.Context, environment string) (*ioriv1.ControllerTarget, error) {
	if environment != f.enrollment.Address.EnvironmentID {
		return nil, errors.New("unexpected target read")
	}
	return proto.CloneOf(f.live), nil
}

func (f *fixture) ReportAssignmentBarrier(_ context.Context, request *ioriv1.ReportAssignmentBarrierRequest, key string) (*operation.Operation, error) {
	saved, err := f.journal.load(f.enrollment)
	if err != nil || saved == nil {
		f.t.Fatalf("report reached transport without durable state: %v", err)
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil || !saved.ReportStarted || !bytes.Equal(body, saved.ReportBody) || key != saved.ReportKey || key == "" {
		f.t.Fatal("report was not persisted exactly before transport")
	}
	f.reports = append(f.reports, body)
	f.keys = append(f.keys, key)
	if f.loseBeforeCommit {
		f.loseBeforeCommit = false
		return nil, errTransportLost
	}
	f.live.Target.Mode = activeMode
	if f.loseReport {
		f.loseReport = false
		return nil, errTransportLost
	}
	if f.driftReport {
		f.setTarget(activeMode, 1, 3)
	}
	receipt, err := anypb.New(&ioriv1.BarrierReceipt{Address: f.live.GetTarget().GetAddress(),
		AssignmentGeneration: request.GetBarrier().GetAssignmentGeneration(), Result: "activated"})
	if err != nil {
		f.t.Fatal(err)
	}
	return &operation.Operation{Done: true, Result: &operation.Operation_Response{Response: receipt}}, nil
}

type fakeOwner struct {
	t                       *testing.T
	target                  store.FenceTarget
	targetCount             int
	scope                   ownercontrol.Scope
	addr                    fenceproof.Address
	signer                  *fenceproof.Signer
	ready                   time.Time
	pair                    pair
	state                   string
	sequence                int64
	open                    bool
	closeWrites, openWrites int
	actions                 []string
	loseOpen                bool
	now                     func() time.Time
	readOpens               int
	failReadOpen            int
	driftPrepare            bool
	wrongProofAddress       bool
}

func (f *fakeOwner) PostStatus(_ context.Context, raw []byte) ([]byte, int, error) {
	f.t.Helper()
	payload, err := ownercontrol.Unwrap(raw, f.scope)
	if err != nil {
		f.t.Fatalf("unscoped owner request: %v", err)
	}
	var request ownerRequest
	if err := json.Unmarshal(payload, &request); err != nil || request.Version != 1 {
		f.t.Fatalf("invalid owner request %q: %v", payload, err)
	}
	f.actions = append(f.actions, request.Action)
	ref := "fence-" + strings.Repeat("c", 64)
	stamp := f.ready.Format(ownerTimeLayout)
	const jobDigest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	reply := func(field string, value any) ([]byte, int, error) {
		result, err := ownercontrol.Wrap(f.scope, map[string]any{"version": 1, "action": request.Action, field: value})
		return result, http.StatusOK, err
	}
	gateReply := func() ([]byte, int, error) {
		result := gate{Pair: f.pair, Open: &f.open}
		if f.target.Kind == "routes" {
			result.EdgeVersion = 1
		}
		return reply("gate", result)
	}
	progressReply := func() ([]byte, int, error) {
		result := progress{Sequence: f.sequence, State: f.state}
		if f.sequence != 0 {
			result.Pair = &f.pair
		}
		return reply("progress", result)
	}
	switch request.Action {
	case "current":
		return progressReply()
	case "prepare":
		if request.Pair == nil || request.ExpectedSequence == nil || *request.ExpectedSequence != f.sequence {
			f.t.Fatal("prepare used a stale CAS")
		}
		f.pair, f.state, f.sequence = *request.Pair, "closing", f.sequence+1
		f.closeWrites++
		if f.driftPrepare {
			f.pair.Revision++
		}
		return progressReply()
	case "advance":
		if request.Pair == nil || *request.Pair != f.pair {
			f.t.Fatal("advance used a different pair")
		}
		f.sequence++
		switch f.state {
		case "closing":
			f.state, f.open = "installed", false
		case "opening":
			f.state, f.open = "open", true
		default:
			f.t.Fatalf("advanced %s workload fence", f.state)
		}
		return progressReply()
	case "close", "close-gate":
		if f.pair != *request.Pair {
			f.pair, f.open = *request.Pair, false
			f.closeWrites++
		}
		return gateReply()
	case "pending":
		if f.closeWrites > 1 {
			return reply("pending", []jobEntry{})
		}
		return reply("pending", []jobEntry{{ComponentID: "init", RunKey: "r1", State: "reserved"},
			{ComponentID: "report", RunKey: "r2", State: "created"}})
	case "seal":
		return reply("entry", jobEntry{ComponentID: request.ComponentID, RunKey: request.RunKey, State: "fenced"})
	case "settle":
		if request.Open == nil || *request.Open {
			f.t.Fatal("Job settlement escaped the closed gate")
		}
		// Historical source generation/revision are distinct from this barrier.
		return reply("outcome", jobOutcome{ComponentID: request.ComponentID, RunKey: request.RunKey,
			RunDefinitionDigest: jobDigest, ImageDigest: jobDigest, RuntimeImageDigest: jobDigest,
			ExecutionEvidenceRef: "previous-job", SourceGeneration: 1, SourceRevision: 1,
			State: "succeeded", CompletedAt: stamp})
	case "measure":
		return reply("measurement", workloadMeasurement{State: f.state, InventoryDigest: jobDigest,
			SnapshotID: ref, InstalledAt: stamp, MeasuredAt: stamp, ReadAt: stamp})
	case "measure-closed":
		return reply("measurement", routeMeasurement{ClosedAt: stamp, EvidenceRef: ref})
	case "measure_closed":
		return reply("measurement", jobMeasurement{ReadyAt: stamp,
			MeasuredAt: f.now().UTC().Truncate(time.Millisecond).Format(ownerTimeLayout), EvidenceRef: ref})
	case "attest", "attest-closed", "attest_closed":
		observed, ok := parseOwnerTime(request.ObservedAt)
		if !ok || request.Pair == nil || *request.Pair != f.pair {
			f.t.Fatal("invalid observation or pair")
		}
		addr := f.addr
		if f.wrongProofAddress {
			addr.EnvironmentID = "ien-00000000000000002"
		}
		signed, err := f.signer.Sign(f.now(), fenceproof.Attempt{Address: addr, Generation: f.pair.Generation,
			Revision: f.pair.Revision, TargetsDigest: f.pair.Digest, RequestedAt: f.ready,
			ObservedAt: observed, Kind: f.target.Kind, TargetID: f.target.TargetID,
			Mechanism: "fenced_at_owner", EvidenceRef: ref})
		if err != nil {
			f.t.Fatal(err)
		}
		return reply("proof", proof{Target: f.target, Mechanism: "fenced_at_owner", EvidenceRef: ref, Attestation: signed})
	case "open", "open-gate":
		if len(request.Proofs) != f.targetCount || f.open {
			f.t.Fatal("open submitted an incomplete bundle or repeated an accepted opening")
		}
		f.openWrites++
		if f.target.Kind == "workloads" {
			var fields map[string]json.RawMessage
			if json.Unmarshal(payload, &fields) != nil || len(fields) != 6 || fields["pair"] != nil ||
				request.ExpectedSequence == nil || *request.ExpectedSequence != f.sequence || len(request.Targets) != f.targetCount {
				f.t.Fatalf("bad workload open wire %s", raw)
			}
			f.state, f.sequence = "opening", f.sequence+1
			return progressReply()
		}
		f.open = true
		if f.loseOpen {
			f.loseOpen = false
			return nil, 0, errTransportLost
		}
		return gateReply()
	case "read-open", "read_open":
		f.readOpens++
		if f.readOpens == f.failReadOpen {
			return nil, 0, errTransportLost
		}
		if !f.open {
			return nil, http.StatusConflict, nil
		}
		return gateReply()
	default:
		return nil, 0, fmt.Errorf("unexpected owner action %s", request.Action)
	}
}

func TestAssignmentControllerConfirmsCompletedVectorAfterBarrierExpiry(t *testing.T) {
	f := newFixture(t)
	// Job reads back once during open. Fail the separate final verification
	// after all three owners' confirmed openings have been persisted.
	f.owners[0].failReadOpen = 2
	f.poll(errTransportLost)
	saved, err := f.journal.load(f.enrollment)
	if err != nil || saved == nil || saved.Done || saved.Next != len(f.owners) {
		t.Fatalf("waiting for durable completion confirmation: %+v, %v", saved, err)
	}
	f.restart()
	f.controller.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	f.owners[1].open = false
	var events []Event
	f.controller.Poll(t.Context(), func(event Event) { events = append(events, event) })
	if len(events) != 1 || events[0].Err == nil || !strings.Contains(events[0].Err.Error(), "read-open: HTTP 409") {
		t.Fatalf("closed gate did not block completion: %+v", events)
	}
	saved, err = f.journal.load(f.enrollment)
	if err != nil || saved == nil || saved.Done {
		t.Fatalf("closed gate was treated as completion: %+v, %v", saved, err)
	}
	f.owners[1].open = true
	f.poll(nil)
	for _, owner := range f.owners {
		if owner.closeWrites != 1 || owner.openWrites != 1 {
			t.Fatalf("%s mutated after proof expiry", owner.target.Kind)
		}
	}
	if len(f.reports) != 1 {
		t.Fatal("completed readback repeated assignment activation")
	}
}

func TestAssignmentControllerResolvesExpiredPendingAndSupersededIntents(t *testing.T) {
	t.Run("unsubmitted pending bundle can renew", func(t *testing.T) {
		f := newFixture(t)
		historical := time.Now().UTC().Add(-10 * time.Minute)
		f.controller.now = func() time.Time { return historical }
		for _, owner := range f.owners {
			owner.now = f.controller.now
			owner.ready = historical.Truncate(time.Millisecond).Add(-time.Second)
		}
		current, err := f.controller.readTarget(t.Context(), f.enrollment)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := current.policyDigest()
		if err != nil {
			t.Fatal(err)
		}
		old := &journalEntry{Version: journalVersion, Binding: f.enrollment.Binding, Pair: current.pair,
			PolicyDigest: digest, NeedsReport: true}
		if err := f.controller.collect(t.Context(), f.enrollment, current, old); err != nil {
			t.Fatal(err)
		}
		f.restart()
		for _, owner := range f.owners {
			owner.now = time.Now
		}
		f.poll(nil)
		if len(f.reports) != 1 || bytes.Equal(f.reports[0], old.ReportBody) || f.keys[0] == old.ReportKey {
			t.Fatal("expired unsubmitted evidence was used")
		}
	})
	t.Run("same-pair attempted report stays immutable", func(t *testing.T) {
		f := newFixture(t)
		f.loseBeforeCommit = true
		f.poll(errTransportLost)
		f.restart()
		f.controller.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
		f.poll(errExpired)
		saved, err := f.journal.load(f.enrollment)
		if err != nil || saved == nil || !saved.ReportStarted || len(f.reports) != 1 ||
			saved.ReportKey != f.keys[0] || !bytes.Equal(saved.ReportBody, f.reports[0]) {
			t.Fatalf("expired attempt was replaced: %+v, %v", saved, err)
		}
		for _, owner := range f.owners {
			if owner.openWrites != 0 {
				t.Fatalf("%s opened without confirmed activation", owner.target.Kind)
			}
		}
	})
	t.Run("fresh greater generation closes and drains the older partial open", func(t *testing.T) {
		f := newFixture(t)
		f.owners[1].loseOpen = true
		f.poll(errTransportLost)
		f.restart()
		f.controller.now = func() time.Time { return time.Now().Add(6 * time.Minute) }
		f.poll(errExpired)
		f.controller.now = time.Now
		f.setTarget(pendingMode, 2, 2)
		f.poll(nil)
		if len(f.reports) != 2 || f.keys[0] == f.keys[1] {
			t.Fatal("successor did not submit its own assignment barrier")
		}
		for _, owner := range f.owners {
			if owner.closeWrites != 2 || !owner.open || owner.pair.Generation != 2 {
				t.Fatalf("%s did not close and open under the successor: %+v", owner.target.Kind, owner)
			}
		}
	})
}
