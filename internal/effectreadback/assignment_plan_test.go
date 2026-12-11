// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
)

func assignmentPlannerTestQuery(t *testing.T) (service.AssignmentPlanQuery, []store.FenceTarget) {
	t.Helper()
	current := store.FenceTarget{Kind: "routes", TargetID: "edge-current"}
	previous := store.FenceTarget{Kind: "routes", TargetID: "edge-previous"}
	ledger := store.FenceTarget{Kind: "jobs", TargetID: "persistent-job-ledger"}
	configured := []store.FenceTarget{current, previous, ledger}
	latest, latestDigest, ok := store.CanonicalFenceTargets(configured)
	if !ok {
		t.Fatal("invalid latest fixture")
	}
	active, activeDigest, ok := store.CanonicalFenceTargets([]store.FenceTarget{ledger, previous})
	if !ok {
		t.Fatal("invalid active fixture")
	}
	const savedSpec = `{ "schemaVersion": "1", "components": [
		{"componentId":"migrate","kind":"job","runKey":"Run.v1","image":"internal-image",
		 "command":{"values":["internal-command"]},"args":{"values":[]},
		 "bindings":[{"kind":"database","ref":{"id":"internal-db","version":"v9"},"envName":"DATABASE_URL","key":"internal-key"}]},
		{"componentId":"web","kind":"web","image":"internal-image","route":{"id":"front","version":"r2"}}
	] }`
	canonical, err := jcs.Transform([]byte(savedSpec))
	if err != nil {
		t.Fatal(err)
	}
	query := service.AssignmentPlanQuery{
		Address: testReadScope(t, configured).Address, ControllerSubjectID: "next-controller", Generation: 6, Revision: 9,
		Current:          &store.Snapshot{Revision: 9, Spec: []byte(savedSpec), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))},
		Latest:           &store.AssignmentRecord{Generation: 5, ControllerSubjectID: "pending-controller", Targets: latest, TargetsDigest: latestDigest},
		Active:           &store.AssignmentRecord{Generation: 4, ControllerSubjectID: "old-controller", Targets: active, TargetsDigest: activeDigest},
		RouteRetirements: []store.RouteRetirement{{RouteID: "old-front", RouteVersion: "r1", RemovedAtRevision: 7}},
	}
	return query, configured
}

type assignmentPlannerObservedRequest struct {
	Version     int                 `json:"version"`
	RequestID   string              `json:"requestId"`
	Scope       assignmentPlanScope `json:"scope"`
	State       json.RawMessage     `json:"state"`
	StateDigest string              `json:"stateDigest"`
}

func readAssignmentPlannerTestRequest(t *testing.T, r *http.Request) assignmentPlannerObservedRequest {
	t.Helper()
	var packet assignmentPlannerObservedRequest
	raw, err := io.ReadAll(r.Body)
	if err != nil || decodeObject(raw, &packet) != nil || packet.Version != 1 || !jwsv1.ValidJTI(packet.RequestID) ||
		r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/plan-assignment" ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" ||
		r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		t.Error("planner received the wrong wire shape, credentials or method")
	}
	canonical, err := jcs.Transform(packet.State)
	if err != nil || packet.StateDigest != fmt.Sprintf("sha256:%x", sha256.Sum256(canonical)) {
		t.Error("state digest did not bind the canonical projected snapshot")
	}
	return packet
}

func replyAssignmentPlannerTest(t *testing.T, w http.ResponseWriter, reply assignmentPlanResponse) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(reply); err != nil {
		t.Error("could not encode planner reply")
	}
}

func assignmentPlannerTestReplyScope(scope assignmentPlanScope) assignmentPlanReplyScope {
	reply := assignmentPlanReplyScope{
		InstallationID: scope.InstallationID, Address: scope.Address, ControllerSubjectID: scope.ControllerSubjectID,
		Generation: scope.Generation, SpecRevision: &scope.SpecRevision,
	}
	if scope.PinnedTargetsDigest != "" {
		reply.PinnedTargetsDigest = &scope.PinnedTargetsDigest
	}
	return reply
}

func TestAssignmentPlannerSendsOnlyScopedProjectionAndAcceptsOwnerInventory(t *testing.T) {
	query, catalogue := assignmentPlannerTestQuery(t)
	query.WorkloadRetirements = []store.WorkloadRetirement{
		{ComponentID: "old-web", ComponentKind: "web", RemovedAtRevision: 7},
		{ComponentID: "old-worker", ComponentKind: "worker", RemovedAtRevision: 7},
		{ComponentID: "old-web", ComponentKind: "web", RemovedAtRevision: 9},
	}
	const plannedRoute = "edge-current"
	required := []store.FenceTarget{{Kind: "routes", TargetID: plannedRoute}, {Kind: "jobs", TargetID: "persistent-job-ledger"}}
	var calls atomic.Int32
	config := placementOwnerConfig(t, newTransportTestCA(t), func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		packet := readAssignmentPlannerTestRequest(t, r)
		if packet.Scope.InstallationID != "installation" || packet.Scope.ControllerSubjectID != query.ControllerSubjectID ||
			packet.Scope.PinnedTargetsDigest != "" || packet.Scope.Address.EnvironmentID != query.Address.EnvironmentID {
			t.Error("planner scope did not match the requested assignment")
		}
		switch call {
		case 1:
			const expected = `"components":[{"componentId":"migrate","kind":"job","runKey":"Run.v1"},{"componentId":"web","kind":"web","route":{"id":"front","version":"r2"}}]`
			const expectedWorkloads = `"workloadRetirements":[{"componentId":"old-web","componentKind":"web","removedAtRevision":"7"},{"componentId":"old-worker","componentKind":"worker","removedAtRevision":"7"},{"componentId":"old-web","componentKind":"web","removedAtRevision":"9"}]`
			for _, hidden := range []string{"internal-image", "internal-command", "internal-db", "internal-key", "schemaVersion", "args", "bindings"} {
				if strings.Contains(string(packet.State), hidden) {
					t.Error("planner received fields outside the placement projection")
				}
			}
			var state assignmentPlanState
			if decodeObject(packet.State, &state) != nil || state.Desired == nil || state.Desired.Digest != query.Current.Digest ||
				!strings.Contains(string(packet.State), expected) || state.Latest == nil || state.Active == nil ||
				!strings.Contains(string(packet.State), expectedWorkloads) || strings.Contains(string(packet.State), "moreWorkloadRetirements") ||
				state.Latest.Generation != 5 || state.Latest.TargetsDigest != query.Latest.TargetsDigest ||
				state.Active.Generation != 4 || state.Active.TargetsDigest != query.Active.TargetsDigest ||
				len(state.RouteRetirements) != 1 || state.RouteRetirements[0].RouteID != "old-front" ||
				state.RouteRetirements[0].RouteVersion != "r1" || state.RouteRetirements[0].RemovedAtRevision != 7 ||
				packet.Scope.Generation != 6 || packet.Scope.SpecRevision != 9 {
				t.Error("planner did not receive the exact current, predecessor, and retirement projection")
			}
		case 2:
			if string(packet.State) != `{"routeRetirements":[]}` || packet.Scope.Generation != 1 || packet.Scope.SpecRevision != 0 {
				t.Error("first generation did not preserve the absent declaration and both absent predecessors")
			}
		case 3:
			var state assignmentPlanState
			if decodeObject(packet.State, &state) != nil || !state.MoreWorkloadRetirements ||
				len(state.WorkloadRetirements) != store.MaxWorkloadRetirements ||
				state.WorkloadRetirements[0].ComponentID != "slot-000" ||
				state.WorkloadRetirements[store.MaxWorkloadRetirements-1].ComponentID != fmt.Sprintf("slot-%03d", store.MaxWorkloadRetirements-1) {
				t.Error("planner did not receive the ordered bounded projection and overflow marker")
			}
		default:
			t.Errorf("unexpected planner request %d", call)
		}
		replyAssignmentPlannerTest(t, w, assignmentPlanResponse{
			Version: 1, RequestID: packet.RequestID, Scope: assignmentPlannerTestReplyScope(packet.Scope), StateDigest: packet.StateDigest,
			Outcome: "complete", Targets: required,
		})
	})
	client, err := NewAssignmentPlanner("installation", config, catalogue)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := store.SortedFenceTargets(required)
	result, err := client.PlanAssignment(t.Context(), query)
	if err != nil || result.Outdated || !slices.Equal(result.Targets, want) || result.Address != query.Address ||
		result.ControllerSubjectID != query.ControllerSubjectID || result.Generation != query.Generation || result.Revision != query.Revision {
		t.Fatalf("complete authoritative inventory rejected: %v", err)
	}
	empty := service.AssignmentPlanQuery{Address: query.Address, ControllerSubjectID: query.ControllerSubjectID, Generation: 1}
	if result, err := client.PlanAssignment(t.Context(), empty); err != nil || result.Generation != 1 ||
		result.Revision != 0 || !slices.Equal(result.Targets, want) || calls.Load() != 2 {
		t.Fatalf("first assignment before declaration was rejected: %v", err)
	}
	bounded := query
	bounded.MoreWorkloadRetirements = true
	bounded.WorkloadRetirements = make([]store.WorkloadRetirement, store.MaxWorkloadRetirements)
	for i := range bounded.WorkloadRetirements {
		bounded.WorkloadRetirements[i] = store.WorkloadRetirement{ComponentID: fmt.Sprintf("slot-%03d", i), ComponentKind: "worker", RemovedAtRevision: 9}
	}
	if result, err := client.PlanAssignment(t.Context(), bounded); err != nil || !slices.Equal(result.Targets, want) || calls.Load() != 3 {
		t.Fatalf("bounded workload retirement snapshot was rejected: %v", err)
	}
}

func TestAssignmentPlannerRejectsIncoherentInputBeforeNetwork(t *testing.T) {
	query, catalogue := assignmentPlannerTestQuery(t)
	var calls atomic.Int32
	config := placementOwnerConfig(t, newTransportTestCA(t), func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	})
	client, err := NewAssignmentPlanner("installation", config, catalogue)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*service.AssignmentPlanQuery)
	}{
		{"wrong requested generation", func(q *service.AssignmentPlanQuery) { q.Generation++ }},
		{"wrong desired revision", func(q *service.AssignmentPlanQuery) { q.Revision-- }},
		{"wrong desired digest", func(q *service.AssignmentPlanQuery) {
			current := *q.Current
			current.Digest = "sha256:" + strings.Repeat("0", 64)
			q.Current = &current
		}},
		{"mismatched active and latest at same generation", func(q *service.AssignmentPlanQuery) {
			active := *q.Active
			active.Generation = q.Latest.Generation
			q.Active = &active
		}},
		{"recheck of wrong controller", func(q *service.AssignmentPlanQuery) {
			q.Generation, q.PinnedTargetsDigest = q.Latest.Generation, q.Latest.TargetsDigest
		}},
		{"retirement from future revision", func(q *service.AssignmentPlanQuery) {
			q.RouteRetirements = slices.Clone(q.RouteRetirements)
			q.RouteRetirements[0].RemovedAtRevision = q.Revision + 1
		}},
		{"workload retirement from future revision", func(q *service.AssignmentPlanQuery) {
			q.WorkloadRetirements = []store.WorkloadRetirement{{ComponentID: "worker", ComponentKind: "worker", RemovedAtRevision: q.Revision + 1}}
		}},
		{"workload retirements out of order", func(q *service.AssignmentPlanQuery) {
			q.WorkloadRetirements = []store.WorkloadRetirement{
				{ComponentID: "slot-b", ComponentKind: "worker", RemovedAtRevision: q.Revision},
				{ComponentID: "slot-a", ComponentKind: "worker", RemovedAtRevision: q.Revision},
			}
		}},
		{"truncated workload retirements without a full page", func(q *service.AssignmentPlanQuery) {
			q.MoreWorkloadRetirements = true
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := query
			test.mutate(&bad)
			if _, err := client.PlanAssignment(t.Context(), bad); err != errAssignmentPlan || calls.Load() != 0 {
				t.Fatalf("incoherent query reached placement owner: %v, requests %d", err, calls.Load())
			}
		})
	}
}

func TestAssignmentPlannerChecksReplyAndRechecksCatalogue(t *testing.T) {
	for _, test := range []struct {
		name       string
		recheck    bool
		dropPinned bool
		change     func(*assignmentPlanResponse)
		wantErr    bool
		outdated   bool
	}{
		{name: "wrong snapshot digest", change: func(r *assignmentPlanResponse) { r.StateDigest = "sha256:" + strings.Repeat("c", 64) }, wantErr: true},
		{name: "wrong echoed revision", change: func(r *assignmentPlanResponse) { (*r.Scope.SpecRevision)-- }, wantErr: true},
		{name: "new outdated plan", change: func(r *assignmentPlanResponse) { r.Outcome = "outdated" }, wantErr: true},
		{name: "new empty plan", change: func(r *assignmentPlanResponse) { r.Targets = []store.FenceTarget{} }, wantErr: true},
		{name: "duplicate inventory", change: func(r *assignmentPlanResponse) { r.Targets = append(r.Targets, r.Targets[0]) }, wantErr: true},
		{name: "unknown proposed target", change: func(r *assignmentPlanResponse) { r.Targets[0].TargetID = "unknown-owner" }, wantErr: true},
		{name: "outdated recheck", recheck: true, change: func(r *assignmentPlanResponse) {
			r.Outcome, r.Targets = "outdated", []store.FenceTarget{}
		}, outdated: true},
		{name: "recheck missing current target", recheck: true, change: func(r *assignmentPlanResponse) {
			r.Targets[0].TargetID = "unknown-owner"
		}, outdated: true},
		{name: "recheck missing pinned predecessor", recheck: true, dropPinned: true, outdated: true},
		{name: "recheck complete empty inventory", recheck: true, change: func(r *assignmentPlanResponse) { r.Targets = []store.FenceTarget{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			query, catalogue := assignmentPlannerTestQuery(t)
			required := catalogue[0]
			if test.recheck {
				query.ControllerSubjectID = query.Latest.ControllerSubjectID
				query.Generation = query.Latest.Generation
				query.PinnedTargetsDigest = query.Latest.TargetsDigest
			}
			if test.dropPinned {
				catalogue = catalogue[:1]
			}
			var calls atomic.Int32
			config := placementOwnerConfig(t, newTransportTestCA(t), func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				packet := readAssignmentPlannerTestRequest(t, r)
				if packet.Scope.PinnedTargetsDigest != query.PinnedTargetsDigest {
					t.Error("wrong pinned inventory digest on recheck")
				}
				reply := assignmentPlanResponse{
					Version: 1, RequestID: packet.RequestID, Scope: assignmentPlannerTestReplyScope(packet.Scope), StateDigest: packet.StateDigest,
					Outcome: "complete", Targets: []store.FenceTarget{required},
				}
				if test.change != nil {
					test.change(&reply)
				}
				replyAssignmentPlannerTest(t, w, reply)
			})
			client, err := NewAssignmentPlanner("installation", config, catalogue)
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.PlanAssignment(t.Context(), query)
			if (err == errAssignmentPlan) != test.wantErr || (!test.wantErr && err != nil) ||
				result.Outdated != test.outdated || calls.Load() != 1 {
				t.Fatalf("plan reply: error %v, outdated %t, requests %d", err, result.Outdated, calls.Load())
			}
		})
	}
}

func TestAssignmentPlannerRequiresExactReplyScopeFieldPresence(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(string) string
	}{
		{"missing zero spec revision", func(raw string) string {
			return strings.Replace(raw, `,"specRevision":"0"`, "", 1)
		}},
		{"present empty pin on new plan", func(raw string) string {
			return strings.Replace(raw, `"specRevision":"0"`, `"specRevision":"0","pinnedTargetsDigest":""`, 1)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture, catalogue := assignmentPlannerTestQuery(t)
			query := service.AssignmentPlanQuery{Address: fixture.Address, ControllerSubjectID: fixture.ControllerSubjectID, Generation: 1}
			config := placementOwnerConfig(t, newTransportTestCA(t), func(w http.ResponseWriter, r *http.Request) {
				packet := readAssignmentPlannerTestRequest(t, r)
				body, err := json.Marshal(assignmentPlanResponse{
					Version: 1, RequestID: packet.RequestID, Scope: assignmentPlannerTestReplyScope(packet.Scope),
					StateDigest: packet.StateDigest, Outcome: "complete", Targets: catalogue,
				})
				raw := test.mutate(string(body))
				if err != nil || raw == string(body) {
					t.Error("could not produce the expected scope presence delta")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, raw)
			})
			client, err := NewAssignmentPlanner("installation", config, catalogue)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.PlanAssignment(t.Context(), query); err != errAssignmentPlan {
				t.Fatalf("unexpected result for invalid scope field presence: %v", err)
			}
		})
	}
}
