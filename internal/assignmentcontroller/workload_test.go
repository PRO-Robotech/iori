//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestOrdinaryWorkloadReplayUsesFrozenPreviewAfterRestart(t *testing.T) {
	f := newOrdinaryWorkloadFixture(t)
	lost := errors.New("execute response lost")
	f.owner.loseResponse = lost
	if err := f.reconcile(); !errors.Is(err, lost) {
		t.Fatalf("initial reconciliation error = %v, want %v", err, lost)
	}
	if len(f.owner.requests) != 2 || f.owner.requests[0].Action != "preview" || f.owner.requests[1].Action != "execute" {
		t.Fatalf("initial calls = %+v", f.owner.requests)
	}
	preview, execute := f.owner.requests[0], f.owner.requests[1]
	if preview.CommandID != "" || preview.ChangeDigest != "" || execute.CommandID == "" ||
		execute.ChangeDigest != f.owner.digest || *preview.Pair != f.pair() || *execute.Pair != f.pair() ||
		preview.ComponentID != "worker" || execute.ComponentID != "worker" {
		t.Fatalf("preview = %+v, execute = %+v", preview, execute)
	}
	f.owner.digest = testWorkloadDigest("d")
	f.restartJournal()
	if err := f.reconcile(); err != nil {
		t.Fatal(err)
	}
	if len(f.owner.requests) != 3 || !reflect.DeepEqual(f.owner.requests[2], execute) || f.owner.dispatches != 1 {
		t.Fatalf("recovery calls = %+v, native dispatches = %d", f.owner.requests, f.owner.dispatches)
	}

	// A new accepted pair has its own intent and reads a new preview.
	f.target.Target.Revision = proto.Int64(8)
	f.target.Current.Revision = 8
	if err := f.reconcile(); err != nil {
		t.Fatal(err)
	}
	if len(f.owner.requests) != 5 || f.owner.requests[3].Action != "preview" ||
		f.owner.requests[4].CommandID == execute.CommandID || f.owner.requests[4].ChangeDigest != f.owner.digest ||
		f.owner.dispatches != 2 {
		t.Fatalf("new revision calls = %+v, native dispatches = %d", f.owner.requests, f.owner.dispatches)
	}
}

func TestOrdinaryWorkloadPreparesPlanBeforeFirstPreview(t *testing.T) {
	f := newOrdinaryWorkloadFixture(t)
	blocked := errors.New("workload plan authority unavailable")
	calls := 0
	f.enrollment.Owners[0].PrepareOrdinaryWorkloadPlan = func(_ context.Context, target *ioriv1.ControllerTarget) error {
		calls++
		if target == f.target || !proto.Equal(target, f.target) || len(f.owner.requests) != 0 {
			t.Fatal("plan preparation must use the exact accepted scope before preview")
		}
		if calls == 1 {
			return blocked
		}
		return nil
	}
	if found, err := f.journal.RecoverOrdinaryWorkloads(t.Context(), f.target, f.enrollment); found || err != nil || calls != 0 {
		t.Fatalf("read-only recovery attempted to prepare a plan: %t, %v, %d", found, err, calls)
	}
	if err := f.reconcile(); !errors.Is(err, blocked) || len(f.owner.requests) != 0 {
		t.Fatalf("plan refusal reached the effect owner: %v, %+v", err, f.owner.requests)
	}
	if err := f.reconcile(); err != nil || calls != 2 || len(f.owner.requests) != 2 {
		t.Fatalf("accepted plan produced %d calls and %d effects: %v", calls, len(f.owner.requests), err)
	}
	f.restartJournal()
	if err := f.reconcile(); err != nil || calls != 2 || len(f.owner.requests) != 3 {
		t.Fatalf("replay of a frozen intent prepared the plan again: %d, %v", calls, err)
	}
}

func TestOrdinaryWorkloadRecoveryRequiresAnExactPreviouslyFrozenIntent(t *testing.T) {
	f := newOrdinaryWorkloadFixture(t)
	recover := func() (bool, error) {
		return f.journal.RecoverOrdinaryWorkloads(t.Context(), f.target, f.enrollment)
	}
	if found, err := recover(); found || err != nil || len(f.owner.requests) != 0 {
		t.Fatalf("recovery without a frozen intent contacted the owner: %v, %v, %+v", found, err, f.owner.requests)
	}
	if err := f.reconcile(); err != nil {
		t.Fatal(err)
	}
	execute := f.owner.requests[1]
	delete(f.owner.commands, execute.CommandID)
	f.restartJournal()
	if found, err := recover(); found || err != nil || len(f.owner.requests) != 3 ||
		f.owner.requests[2].Action != "recover" || f.owner.dispatches != 1 {
		t.Fatalf("recovery reserved a command absent from the owner journal: %v, %v, %+v", found, err, f.owner.requests)
	}
	f.owner.modifyAction = "recover"
	f.owner.modifyReply = func(_ *ownercontrol.Scope, reply map[string]any) {
		reply["recovery"].(map[string]any)["found"] = true
	}
	if found, err := recover(); found || !errors.Is(err, errOwnerResponse) {
		t.Fatalf("malformed recovery was accepted: %v, %v", found, err)
	}
	f.target.Target.Revision = proto.Int64(8)
	f.target.Current.Revision = 8
	if found, err := recover(); found || err != nil || len(f.owner.requests) != 4 {
		t.Fatalf("recovery reused an earlier pair's intent: %v, %v, %+v", found, err, f.owner.requests)
	}
}

func TestOrdinaryWorkloadRejectsInvalidTargetBeforeOwnerCalls(t *testing.T) {
	tests := []struct {
		name   string
		change func(*ordinaryWorkloadFixture)
	}{
		{"foreign account namespace", func(f *ordinaryWorkloadFixture) { f.target.Target.Address.AccountId = "foreign-account" }},
		{"foreign environment", func(f *ordinaryWorkloadFixture) { f.target.Target.Address.EnvironmentId = "ien-00000000000000002" }},
		{"owner outside canonical address", func(f *ordinaryWorkloadFixture) { f.enrollment.Owners[0].Address.AccountID = "foreign-account" }},
		{"wrong inventory target", func(f *ordinaryWorkloadFixture) { f.target.ProtectedTargets[0].TargetId = "foreign-owner" }},
		{"wrong inventory digest", func(f *ordinaryWorkloadFixture) { f.target.ProtectedTargetsDigest = testWorkloadDigest("d") }},
		{"wrong declaration fingerprint", func(f *ordinaryWorkloadFixture) {
			f.target.Current.ComponentFingerprints[0].Fingerprint = testWorkloadDigest("e")
		}},
		{"drifted declaration", func(f *ordinaryWorkloadFixture) { f.target.Current.Spec.Components[0].Replicas = proto.Int32(5) }},
		{"wrong revision", func(f *ordinaryWorkloadFixture) { f.target.Current.Revision++ }},
		{"pending assignment", func(f *ordinaryWorkloadFixture) { f.target.Target.Mode = pendingMode }},
		{"outdated plan", func(f *ordinaryWorkloadFixture) { f.target.PlanState = "outdated" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newOrdinaryWorkloadFixture(t)
			test.change(f)
			if err := f.reconcile(); err == nil || len(f.owner.requests) != 0 {
				t.Fatalf("invalid target error = %v, calls = %+v", err, f.owner.requests)
			}
		})
	}
}

func TestOrdinaryWorkloadOnlyDrivesEnrolledComponents(t *testing.T) {
	f := newOrdinaryWorkloadFixture(t)
	worker := proto.CloneOf(f.target.GetCurrent().GetSpec().GetComponents()[0])
	other := proto.CloneOf(worker)
	other.ComponentId = "unmanaged-worker"
	f.setDeclaration(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{worker, other}})
	if err := f.reconcile(); err != nil || len(f.owner.requests) != 2 {
		t.Fatalf("unenrolled component blocked or changed the workload calls: %v, %+v", err, f.owner.requests)
	}
	for _, request := range f.owner.requests {
		if request.ComponentID != worker.GetComponentId() {
			t.Fatalf("undertook component %q outside the ordinary capability", request.ComponentID)
		}
	}
	f.enrollment.Owners[0].OrdinaryWorkloadComponentID = ""
	if err := f.reconcile(); err != nil || len(f.owner.requests) != 2 {
		t.Fatalf("barrier-only enrollment attempted an effect: %v, %+v", err, f.owner.requests)
	}
}

func TestOrdinaryWorkloadSeparatesJobsAndManagedHTTPS(t *testing.T) {
	f := newOrdinaryWorkloadFixture(t)
	noCalls := ordinaryOwnerTransportFunc(func(context.Context, []byte) ([]byte, int, error) {
		t.Fatal("ordinary work contacted an owner without the selected ordinary workload capability")
		return nil, 0, nil
	})
	addOwner := func(kind, id, component string) {
		scope := f.owner.scope
		scope.Target = store.FenceTarget{Kind: kind, TargetID: id}
		f.enrollment.Owners = append(f.enrollment.Owners, Owner{Scope: scope, Transport: noCalls, OrdinaryWorkloadComponentID: component})
	}
	addOwner("jobs", "jobs-owner", "")
	addOwner("routes", "route-owner", "")
	addOwner("workloads", "routed-workload-owner", "routed")
	image := f.target.Current.GetSpec().GetComponents()[0].GetImage()
	f.setDeclaration(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{
		proto.CloneOf(f.target.GetCurrent().GetSpec().GetComponents()[0]),
		{ComponentId: "run", Kind: "job", Image: image, RunKey: proto.String("first-run")},
		{ComponentId: "routed", Kind: "web", Image: image, Route: &ioriv1.ExternalRef{Id: "public-route", Version: "v1"},
			ContainerPort: proto.Int32(8080), ReadinessProbe: &ioriv1.Probe{Path: "/ready", Port: 8080}},
	}})
	f.setInventory()
	if err := f.reconcile(); err != nil || len(f.owner.requests) != 2 {
		t.Fatalf("mixed declaration error = %v, ordinary calls = %+v", err, f.owner.requests)
	}
}

func TestOrdinaryWorkloadRejectsMalformedOwnerResponsesAndUnappliedCommands(t *testing.T) {
	tests := []struct {
		name    string
		action  string
		change  func(*ownercontrol.Scope, map[string]any)
		status  int
		wantErr error
	}{
		{"reply from neighboring namespace", "preview", func(s *ownercontrol.Scope, _ map[string]any) { s.Address.AccountID = "foreign-account" }, 0, ownercontrol.ErrScope},
		{"reply from neighboring target", "preview", func(s *ownercontrol.Scope, _ map[string]any) { s.Target.TargetID = "foreign-owner" }, 0, ownercontrol.ErrScope},
		{"unknown preview field", "preview", func(_ *ownercontrol.Scope, r map[string]any) { r["unknown"] = true }, 0, errOwnerResponse},
		{"legacy preview reply", "preview", func(_ *ownercontrol.Scope, r map[string]any) {
			delete(r, "componentId")
			delete(r, "pair")
		}, 0, errOwnerResponse},
		{"wrong preview component", "preview", func(_ *ownercontrol.Scope, r map[string]any) { r["componentId"] = "another-component" }, 0, errOwnerResponse},
		{"wrong preview pair", "preview", func(_ *ownercontrol.Scope, r map[string]any) { r["pair"].(*pair).Revision++ }, 0, errOwnerResponse},
		{"wrong preview action", "preview", func(_ *ownercontrol.Scope, r map[string]any) { r["action"] = "preview-retirement" }, 0, errOwnerResponse},
		{"bad preview digest", "preview", func(_ *ownercontrol.Scope, r map[string]any) { r["changeDigest"] = "malformed" }, 0, errOwnerResponse},
		{"wrong execute pair", "execute", func(_ *ownercontrol.Scope, r map[string]any) { r["pair"].(*pair).Generation++ }, 0, errOwnerResponse},
		{"wrong execute id", "execute", func(_ *ownercontrol.Scope, r map[string]any) {
			r["command"].(map[string]any)["commandId"] = "another-command"
		}, 0, errOwnerResponse},
		{"wrong execute digest", "execute", func(_ *ownercontrol.Scope, r map[string]any) {
			r["command"].(map[string]any)["changeDigest"] = testWorkloadDigest("e")
		}, 0, errOwnerResponse},
		{"unknown execute field", "execute", func(_ *ownercontrol.Scope, r map[string]any) { r["command"].(map[string]any)["ready"] = true }, 0, errOwnerResponse},
		{"unknown command state", "execute", func(_ *ownercontrol.Scope, r map[string]any) { r["command"].(map[string]any)["state"] = "ready" }, 0, errOwnerResponse},
		{"reserved", "execute", func(_ *ownercontrol.Scope, r map[string]any) {
			r["command"].(map[string]any)["state"] = workloadfence.Reserved
		}, 0, errWorkloadUnsettled},
		{"rejected apply", "execute", func(_ *ownercontrol.Scope, r map[string]any) {
			r["command"].(map[string]any)["state"] = workloadfence.Stopped
		}, 0, errWorkloadStopped},
		{"refused execute", "execute", nil, http.StatusForbidden, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newOrdinaryWorkloadFixture(t)
			f.owner.modifyAction, f.owner.modifyReply, f.owner.status = test.action, test.change, test.status
			err := f.reconcile()
			if err == nil || (test.wantErr != nil && !errors.Is(err, test.wantErr)) {
				t.Fatalf("reconciliation error = %v, want %v", err, test.wantErr)
			}
			if test.action == "preview" && len(f.owner.requests) != 1 {
				t.Fatalf("unverified preview reached Execute: %+v", f.owner.requests)
			}
		})
	}
}

type ordinaryWorkloadFixture struct {
	t          *testing.T
	directory  string
	journal    *Journal
	enrollment Enrollment
	target     *ioriv1.ControllerTarget
	owner      *ordinaryOwnerTransport
}

func newOrdinaryWorkloadFixture(t *testing.T) *ordinaryWorkloadFixture {
	t.Helper()
	f := &ordinaryWorkloadFixture{t: t, directory: t.TempDir()}
	if err := os.Chmod(f.directory, 0700); err != nil {
		t.Fatal(err)
	}
	address := fenceproof.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000001"}
	scope := ownercontrol.Scope{InstallationID: "installation", ControllerID: "controller", Address: address,
		Target: store.FenceTarget{Kind: "workloads", TargetID: "ordinary-owner"}}
	f.owner = &ordinaryOwnerTransport{scope: scope, digest: testWorkloadDigest("b"), commands: make(map[string]string)}
	f.enrollment = Enrollment{Address: address, Binding: testWorkloadDigest("a"), Owners: []Owner{
		{Scope: scope, Transport: f.owner, OrdinaryWorkloadComponentID: "worker"},
	}}
	f.target = &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID, ProjectId: address.ProjectID,
			ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}, Mode: activeMode, Generation: 2, Revision: proto.Int64(7)},
		Current: &ioriv1.SpecSnapshot{Revision: 7}, PlanState: "usable",
		TrustedBuildState: &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: 2, RequiredPlatforms: []string{"linux/amd64"}},
	}
	f.setDeclaration(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{
		{ComponentId: "worker", Kind: "worker", Image: "registry.example/worker@" + testWorkloadDigest("c")},
	}})
	f.setInventory()
	f.restartJournal()
	t.Cleanup(func() { _ = f.journal.Close() })
	return f
}

func (f *ordinaryWorkloadFixture) restartJournal() {
	f.t.Helper()
	if f.journal != nil {
		if err := f.journal.Close(); err != nil {
			f.t.Fatal(err)
		}
	}
	journal, err := OpenJournal(f.directory)
	if err != nil {
		f.t.Fatal(err)
	}
	f.journal = journal
}

func (f *ordinaryWorkloadFixture) setInventory() {
	f.t.Helper()
	inventory, digest, ok := store.CanonicalFenceTargets(targets(f.enrollment))
	if !ok {
		f.t.Fatal("invalid protected inventory fixture")
	}
	f.target.ProtectedTargetsDigest = digest
	f.target.ProtectedTargets = nil
	for _, item := range inventory {
		f.target.ProtectedTargets = append(f.target.ProtectedTargets, &ioriv1.FenceTarget{Kind: item.Kind, TargetId: item.TargetID})
	}
}

func (f *ordinaryWorkloadFixture) setDeclaration(desired *ioriv1.ApplicationSpec) {
	f.t.Helper()
	normalized, err := spec.NormalizeV1(desired, spec.Version3)
	if err != nil {
		f.t.Fatal(err)
	}
	current := f.target.GetCurrent()
	current.Spec, current.SpecDigest, current.NormalizationVersion = normalized.Spec, normalized.Digest, spec.Version3
	current.ComponentFingerprints = nil
	for _, component := range normalized.Spec.Components {
		id := component.GetComponentId()
		current.ComponentFingerprints = append(current.ComponentFingerprints,
			&ioriv1.ComponentFingerprint{ComponentId: id, Fingerprint: normalized.ComponentFingerprints[id]})
	}
}

func (f *ordinaryWorkloadFixture) pair() pair {
	return pair{Generation: f.target.Target.GetGeneration(), Revision: f.target.Target.GetRevision(), Digest: f.target.ProtectedTargetsDigest}
}

func (f *ordinaryWorkloadFixture) reconcile() error {
	return f.journal.ReconcileOrdinaryWorkloads(f.t.Context(), f.target, f.enrollment)
}

func testWorkloadDigest(value string) string { return "sha256:" + strings.Repeat(value, 64) }

type ordinaryOwnerTransportFunc func(context.Context, []byte) ([]byte, int, error)

func (f ordinaryOwnerTransportFunc) PostStatus(ctx context.Context, body []byte) ([]byte, int, error) {
	return f(ctx, body)
}

type ordinaryOwnerTransport struct {
	scope        ownercontrol.Scope
	digest       string
	requests     []ownerRequest
	commands     map[string]string
	dispatches   int
	loseResponse error
	modifyAction string
	modifyReply  func(*ownercontrol.Scope, map[string]any)
	status       int
}

func (f *ordinaryOwnerTransport) PostStatus(_ context.Context, raw []byte) ([]byte, int, error) {
	body, err := ownercontrol.Unwrap(raw, f.scope)
	if err != nil {
		return nil, 0, err
	}
	var request ownerRequest
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &request) != nil || json.Unmarshal(body, &fields) != nil || request.Version != 1 || request.Pair == nil {
		return nil, 0, errors.New("invalid owner request")
	}
	f.requests = append(f.requests, request)
	echoedPair := *request.Pair
	reply := map[string]any{"version": 1, "action": request.Action, "pair": &echoedPair, "componentId": request.ComponentID}
	switch request.Action {
	case "preview":
		if len(fields) != 4 || request.ComponentID != "worker" {
			return nil, 0, errors.New("unexpected Preview arguments")
		}
		reply["changeDigest"] = f.digest
	case "execute":
		if len(fields) != 6 || request.ComponentID != "worker" || request.CommandID == "" || request.ChangeDigest == "" {
			return nil, 0, errors.New("unexpected Execute arguments")
		}
		if f.modifyAction == request.Action && f.status != 0 {
			return nil, f.status, nil
		}
		if digest, found := f.commands[request.CommandID]; found {
			if digest != request.ChangeDigest {
				return nil, http.StatusConflict, nil
			}
		} else {
			if request.ChangeDigest != f.digest {
				return nil, http.StatusForbidden, nil
			}
			f.commands[request.CommandID] = request.ChangeDigest
			f.dispatches++
		}
		if f.loseResponse != nil {
			err := f.loseResponse
			f.loseResponse = nil
			return nil, 0, err
		}
		reply["command"] = map[string]any{"commandId": request.CommandID, "changeDigest": request.ChangeDigest, "state": workloadfence.Committed}
	case "recover":
		if len(fields) != 6 || request.ComponentID != "worker" || request.CommandID == "" || request.ChangeDigest == "" {
			return nil, 0, errors.New("unexpected Recover arguments")
		}
		digest, found := f.commands[request.CommandID]
		recovery := map[string]any{"found": found}
		if found {
			if digest != request.ChangeDigest {
				return nil, http.StatusConflict, nil
			}
			recovery["command"] = map[string]any{"commandId": request.CommandID, "changeDigest": digest, "state": workloadfence.Committed}
		}
		reply["recovery"] = recovery
	default:
		return nil, 0, errors.New("unexpected workload effect action")
	}
	scope := f.scope
	if f.modifyAction == request.Action && f.modifyReply != nil {
		f.modifyReply(&scope, reply)
	}
	encoded, err := ownercontrol.Wrap(scope, reply)
	return encoded, http.StatusOK, err
}
