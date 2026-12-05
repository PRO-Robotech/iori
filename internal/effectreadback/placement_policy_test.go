// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func fixedPlacementFixture() FixedPlacementProfile {
	return FixedPlacementProfile{
		Address: FixedPlacementAddress{
			AccountID: "account-a", ProjectID: "project-a",
			ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg",
		},
		Readers:     []string{"spiffe://d6.test/reader/iori"},
		Controllers: []string{"controller-current", "controller-previous"},
		Targets: []store.FenceTarget{
			{Kind: "workloads", TargetID: "workloads-current"},
			{Kind: "workloads", TargetID: "workloads-previous"},
			{Kind: "routes", TargetID: "routes-current"},
			{Kind: "routes", TargetID: "routes-previous"},
			{Kind: "jobs", TargetID: "jobs"},
		},
		WorkloadTargetID: "workloads-current",
		JobTargetID:      "jobs",
		Routes: []FixedPlacementRoute{
			{RouteID: "front", RouteVersion: "v2", TargetID: "routes-current"},
			{RouteID: "front", RouteVersion: "v1", TargetID: "routes-previous"},
		},
		RetiredRoutes: []FixedPlacementRetiredRoute{{
			RouteID: "front", RouteVersion: "v1", RemovedAtRevision: "2", Generation: "3", SpecRevision: "4",
		}},
		RetiredWorkloads: []FixedPlacementRetiredWorkload{{
			ComponentID: "front", ComponentKind: "web", RemovedAtRevision: "2", SnapshotID: "placement-front-2",
			Generation: "3", SpecRevision: "4", TargetID: "workloads-previous",
			Slots: []FixedPlacementRetiredSlot{
				{TargetID: "workloads-previous", ClusterID: "cluster-b", NamespaceUID: "ns-b", DeploymentUID: "deploy-b"},
				{TargetID: "workloads-current", ClusterID: "cluster-a", NamespaceUID: "ns-a", DeploymentUID: "deploy-a"},
			},
		}},
	}
}

func compileFixedPlacementFixture(t *testing.T, profile FixedPlacementProfile) *fixedPlacement {
	t.Helper()
	policies, err := compileFixedPlacement([]FixedPlacementProfile{profile})
	if err != nil {
		t.Fatal(err)
	}
	policy, ok := policies[wireAddress(profile.Address)]
	if !ok {
		t.Fatal("exact Environment profile missing")
	}
	return policy
}

func TestFixedPlacementProfileValidation(t *testing.T) {
	profile := fixedPlacementFixture()
	policy := compileFixedPlacementFixture(t, profile)
	if !policy.canRead(profile.Readers[0]) || policy.canRead(profile.Readers[0]+"/other") {
		t.Fatal("readers must match a pinned URI exactly")
	}
	if _, err := compileFixedPlacement(nil); err == nil {
		t.Fatal("empty profile list accepted")
	}
	if _, err := compileFixedPlacement([]FixedPlacementProfile{profile, profile}); err == nil {
		t.Fatal("duplicate Environment profile accepted")
	}

	for name, change := range map[string]func(*FixedPlacementProfile){
		"invalid Environment":      func(p *FixedPlacementProfile) { p.Address.EnvironmentID += "*" },
		"missing readers":          func(p *FixedPlacementProfile) { p.Readers = nil },
		"alias reader":             func(p *FixedPlacementProfile) { p.Readers[0] += "/../other" },
		"duplicate reader":         func(p *FixedPlacementProfile) { p.Readers = append(p.Readers, p.Readers[0]) },
		"missing controllers":      func(p *FixedPlacementProfile) { p.Controllers = nil },
		"controller category":      func(p *FixedPlacementProfile) { p.Controllers[0] = "service_account:controller-current" },
		"duplicate controller":     func(p *FixedPlacementProfile) { p.Controllers = append(p.Controllers, p.Controllers[0]) },
		"empty inventory":          func(p *FixedPlacementProfile) { p.Targets = nil },
		"duplicate target":         func(p *FixedPlacementProfile) { p.Targets = append(p.Targets, p.Targets[0]) },
		"unknown workload target":  func(p *FixedPlacementProfile) { p.WorkloadTargetID = "routes-current" },
		"unknown job target":       func(p *FixedPlacementProfile) { p.JobTargetID = "workloads-current" },
		"unknown route target":     func(p *FixedPlacementProfile) { p.Routes[0].TargetID = "jobs" },
		"ambiguous route version":  func(p *FixedPlacementProfile) { p.Routes[1].RouteVersion = p.Routes[0].RouteVersion },
		"invalid route version":    func(p *FixedPlacementProfile) { p.Routes[0].RouteVersion = "*" },
		"unknown retired route":    func(p *FixedPlacementProfile) { p.RetiredRoutes[0].RouteVersion = "v0" },
		"retired route generation": func(p *FixedPlacementProfile) { p.RetiredRoutes[0].Generation = "03" },
		"retired route revision":   func(p *FixedPlacementProfile) { p.RetiredRoutes[0].SpecRevision = "9223372036854775808" },
		"route removed at first revision": func(p *FixedPlacementProfile) {
			p.RetiredRoutes[0].RemovedAtRevision = "1"
		},
		"route removed after scope": func(p *FixedPlacementProfile) { p.RetiredRoutes[0].RemovedAtRevision = "5" },
		"duplicate retired route scope": func(p *FixedPlacementProfile) {
			p.RetiredRoutes = append(p.RetiredRoutes, p.RetiredRoutes[0])
		},
		"noncanonical generation":  func(p *FixedPlacementProfile) { p.RetiredWorkloads[0].Generation = "03" },
		"zero retirement revision": func(p *FixedPlacementProfile) { p.RetiredWorkloads[0].SpecRevision = "0" },
		"removal after read scope": func(p *FixedPlacementProfile) { p.RetiredWorkloads[0].RemovedAtRevision = "5" },
		"invalid retirement kind":  func(p *FixedPlacementProfile) { p.RetiredWorkloads[0].ComponentKind = "job" },
		"unknown retirement owner": func(p *FixedPlacementProfile) { p.RetiredWorkloads[0].TargetID = "jobs" },
		"missing slot evidence":    func(p *FixedPlacementProfile) { p.RetiredWorkloads[0].Slots = nil },
		"unknown slot target":      func(p *FixedPlacementProfile) { p.RetiredWorkloads[0].Slots[0].TargetID = "jobs" },
		"invalid slot identity":    func(p *FixedPlacementProfile) { p.RetiredWorkloads[0].Slots[0].DeploymentUID = "" },
		"duplicate slot": func(p *FixedPlacementProfile) {
			p.RetiredWorkloads[0].Slots = append(p.RetiredWorkloads[0].Slots, p.RetiredWorkloads[0].Slots[0])
		},
		"duplicate retirement binding": func(p *FixedPlacementProfile) {
			p.RetiredWorkloads = append(p.RetiredWorkloads, p.RetiredWorkloads[0])
		},
		"alternative snapshot for exact scope": func(p *FixedPlacementProfile) {
			alternative := p.RetiredWorkloads[0]
			alternative.SnapshotID = "alternative-snapshot"
			p.RetiredWorkloads = append(p.RetiredWorkloads, alternative)
		},
		"incomplete coverage for later generation": func(p *FixedPlacementProfile) {
			alternative := p.RetiredWorkloads[0]
			alternative.SnapshotID, alternative.Generation, alternative.SpecRevision = "alternative-snapshot", "4", "5"
			alternative.Slots = alternative.Slots[:1]
			p.RetiredWorkloads = append(p.RetiredWorkloads, alternative)
		},
		"alternative owner for later revision": func(p *FixedPlacementProfile) {
			alternative := p.RetiredWorkloads[0]
			alternative.SnapshotID, alternative.SpecRevision, alternative.TargetID = "alternative-snapshot", "5", "workloads-current"
			p.RetiredWorkloads = append(p.RetiredWorkloads, alternative)
		},
	} {
		t.Run(name, func(t *testing.T) {
			profile := fixedPlacementFixture()
			change(&profile)
			if _, err := compileFixedPlacement([]FixedPlacementProfile{profile}); err == nil {
				t.Fatal("invalid profile accepted")
			}
		})
	}
}

func TestFixedPlacementPlansCompleteInventory(t *testing.T) {
	profile := fixedPlacementFixture()
	policy := compileFixedPlacementFixture(t, profile)
	full, fullDigest, _ := store.CanonicalFenceTargets(profile.Targets)
	scope := assignmentPlanScope{
		Address: wireAddress(profile.Address), ControllerSubjectID: profile.Controllers[0], Generation: 1,
	}
	initial := assignmentPlanState{}
	outcome, targets, ok := policy.plan(scope, initial)
	if !ok || outcome != "complete" || !slices.Equal(targets, full) {
		t.Fatalf("initial plan=%q %v %t, want full inventory %v", outcome, targets, ok, full)
	}
	targets[0] = store.FenceTarget{}
	profile.Targets[0] = store.FenceTarget{}
	if outcome, targets, ok := policy.plan(scope, initial); !ok || outcome != "complete" || !slices.Equal(targets, full) {
		t.Fatalf("compiled inventory mutated: %q %v %t", outcome, targets, ok)
	}

	previous, previousDigest, _ := store.CanonicalFenceTargets(full[:1])
	scope.Generation, scope.SpecRevision = 2, 3
	state := assignmentPlanState{
		Desired: &assignmentDesired{
			Digest: fullDigest,
			Components: []assignmentComponent{
				{ComponentID: "front", Kind: "web", Route: &selectorRef{ID: "front", Version: "v2"}},
				{ComponentID: "batch", Kind: "job", RunKey: "run"},
			},
		},
		Latest: &assignmentGeneration{
			Generation: 1, ControllerSubjectID: profile.Controllers[1], Targets: previous, TargetsDigest: previousDigest,
		},
		RouteRetirements:        []assignmentRetirement{{RouteID: "front", RouteVersion: "v1", RemovedAtRevision: 2}},
		MoreWorkloadRetirements: true,
	}
	state.Active = state.Latest
	if outcome, targets, ok := policy.plan(scope, state); !ok || outcome != "complete" || !slices.Equal(targets, full) {
		t.Fatalf("handoff omitted potential historic effects: %q %v %t", outcome, targets, ok)
	}

	recheck := scope
	recheck.Generation, recheck.ControllerSubjectID, recheck.PinnedTargetsDigest = 1, profile.Controllers[1], previousDigest
	if outcome, targets, ok := policy.plan(recheck, state); !ok || outcome != "outdated" || !slices.Equal(targets, full) {
		t.Fatalf("subset recheck=%q %v %t, want outdated and full inventory", outcome, targets, ok)
	}
	same := state
	same.Latest = &assignmentGeneration{
		Generation: 1, ControllerSubjectID: profile.Controllers[1], Targets: full, TargetsDigest: fullDigest,
	}
	same.Active = same.Latest
	recheck.PinnedTargetsDigest = fullDigest
	if outcome, _, ok := policy.plan(recheck, same); !ok || outcome != "complete" {
		t.Fatalf("complete recheck=%q %t", outcome, ok)
	}

	invalidTargets, invalidDigest, _ := store.CanonicalFenceTargets([]store.FenceTarget{
		{Kind: "jobs", TargetID: "unlisted"},
	})
	t.Run("uncovered prior target", func(t *testing.T) {
		changed := state
		changed.Latest = &assignmentGeneration{
			Generation: 1, ControllerSubjectID: profile.Controllers[1], Targets: invalidTargets, TargetsDigest: invalidDigest,
		}
		changed.Active = changed.Latest
		if _, _, ok := policy.plan(scope, changed); ok {
			t.Fatal("plan accepted a prior owner outside the fixed inventory")
		}
	})
	t.Run("uncovered active target", func(t *testing.T) {
		changed := state
		changed.Latest = &assignmentGeneration{
			Generation: 2, ControllerSubjectID: profile.Controllers[1], Targets: previous, TargetsDigest: previousDigest,
		}
		changed.Active = &assignmentGeneration{
			Generation: 1, ControllerSubjectID: profile.Controllers[1], Targets: invalidTargets, TargetsDigest: invalidDigest,
		}
		request := scope
		request.Generation = 3
		if _, _, ok := policy.plan(request, changed); ok {
			t.Fatal("plan accepted an active owner outside the fixed inventory")
		}
	})
	t.Run("unknown controller", func(t *testing.T) {
		request := scope
		request.ControllerSubjectID = "unlisted"
		if _, _, ok := policy.plan(request, state); ok {
			t.Fatal("plan accepted an unlisted controller")
		}
	})
	t.Run("former controller outside current allowlist", func(t *testing.T) {
		changed := state
		changed.Latest = &assignmentGeneration{
			Generation: 1, ControllerSubjectID: "former",
			Targets: previous, TargetsDigest: previousDigest,
		}
		changed.Active = changed.Latest
		if outcome, targets, ok := policy.plan(scope, changed); !ok || outcome != "complete" || !slices.Equal(targets, full) {
			t.Fatalf("handoff from former controller=%q %v %t", outcome, targets, ok)
		}
	})
	t.Run("unknown live route", func(t *testing.T) {
		changed := state
		changed.Desired = &assignmentDesired{
			Digest: fullDigest, Components: []assignmentComponent{
				{ComponentID: "front", Kind: "web", Route: &selectorRef{ID: "front", Version: "v3"}},
			},
		}
		if _, _, ok := policy.plan(scope, changed); ok {
			t.Fatal("plan accepted an unlisted live route version")
		}
	})
	t.Run("unknown retired route", func(t *testing.T) {
		changed := state
		changed.RouteRetirements = []assignmentRetirement{{RouteID: "front", RouteVersion: "v0", RemovedAtRevision: 2}}
		if _, _, ok := policy.plan(scope, changed); ok {
			t.Fatal("plan accepted an unlisted retired route version")
		}
	})
	t.Run("missing explicit job placement", func(t *testing.T) {
		profile := fixedPlacementFixture()
		profile.JobTargetID = ""
		policy := compileFixedPlacementFixture(t, profile)
		if _, _, ok := policy.plan(scope, state); ok {
			t.Fatal("plan inferred a job owner from the full inventory")
		}
	})
	t.Run("missing retired workload class", func(t *testing.T) {
		profile := fixedPlacementFixture()
		profile.Targets = profile.Targets[2:]
		profile.WorkloadTargetID = ""
		profile.RetiredWorkloads = nil
		policy := compileFixedPlacementFixture(t, profile)
		request := scope
		request.Generation = 1
		state := assignmentPlanState{
			Desired: &assignmentDesired{
				Digest: fullDigest, Components: []assignmentComponent{{ComponentID: "batch", Kind: "job", RunKey: "run"}},
			},
		}
		if outcome, _, ok := policy.plan(request, state); !ok || outcome != "complete" {
			t.Fatalf("job-only plan=%q %t", outcome, ok)
		}
		state.WorkloadRetirements = []assignmentWorkloadRetirement{{
			ComponentID: "old-worker", ComponentKind: "worker", RemovedAtRevision: 2,
		}}
		if _, _, ok := policy.plan(request, state); ok {
			t.Fatal("plan accepted retired workloads without an authorized workload target")
		}
	})
}

func TestFixedPlacementResolvesOnlyExactOwnerAndCoverage(t *testing.T) {
	profile := fixedPlacementFixture()
	retired := profile.RetiredWorkloads[0]
	empty := retired
	empty.SnapshotID, empty.ComponentID, empty.Slots = "empty-snapshot", "empty-worker", []FixedPlacementRetiredSlot{}
	profile.RetiredWorkloads = append(profile.RetiredWorkloads, empty)
	policy := compileFixedPlacementFixture(t, profile)
	_, digest, _ := store.CanonicalFenceTargets(profile.Targets)
	scope := wireScope{
		Address: wireAddress(profile.Address), AssignmentGeneration: 3, SpecRevision: 4, ProtectedTargetsDigest: digest,
	}
	slotDigest, err := jcsDigest([]byte(`[
		{"targetId":"workloads-current","clusterId":"cluster-a","namespaceUid":"ns-a","deploymentUid":"deploy-a"},
		{"targetId":"workloads-previous","clusterId":"cluster-b","namespaceUid":"ns-b","deploymentUid":"deploy-b"}
	]`))
	if err != nil {
		t.Fatal(err)
	}
	emptyDigest, err := jcsDigest([]byte("[]"))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		item     statusevidence.ReadItem
		want     store.FenceTarget
		coverage string
	}{
		{"instances", statusevidence.ReadItem{Kind: statusevidence.KindInstances},
			store.FenceTarget{Kind: "workloads", TargetID: "workloads-current"}, ""},
		{"job", statusevidence.ReadItem{Kind: statusevidence.KindJob},
			store.FenceTarget{Kind: "jobs", TargetID: "jobs"}, ""},
		{"live route", statusevidence.ReadItem{Kind: statusevidence.KindRoute, RouteID: "front", RouteVersion: "v2"},
			store.FenceTarget{Kind: "routes", TargetID: "routes-current"}, ""},
		{"retired workload", statusevidence.ReadItem{
			Kind: statusevidence.KindRetiredWorkload, ComponentID: "front", ComponentKind: "web",
			RemovedAtRevision: 2, SnapshotID: retired.SnapshotID,
		}, store.FenceTarget{Kind: "workloads", TargetID: "workloads-previous"}, slotDigest},
		{"explicit empty coverage", statusevidence.ReadItem{
			Kind: statusevidence.KindRetiredWorkload, ComponentID: empty.ComponentID, ComponentKind: "web",
			RemovedAtRevision: 2, SnapshotID: empty.SnapshotID,
		}, store.FenceTarget{Kind: "workloads", TargetID: "workloads-previous"}, emptyDigest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, coverage, ok := policy.resolve(scope, tc.item)
			if !ok || target != tc.want || coverage != tc.coverage {
				t.Fatalf("resolve=(%v, %q, %t), want (%v, %q, true)", target, coverage, ok, tc.want, tc.coverage)
			}
		})
	}
	item := statusevidence.ReadItem{
		Kind: statusevidence.KindRetiredWorkload, ComponentID: "front", ComponentKind: "web",
		RemovedAtRevision: 2, SnapshotID: retired.SnapshotID,
	}
	_, subsetDigest, _ := store.CanonicalFenceTargets(profile.Targets[:1])
	for name, change := range map[string]func(*wireScope, *statusevidence.ReadItem){
		"scope generation": func(s *wireScope, _ *statusevidence.ReadItem) { s.AssignmentGeneration++ },
		"scope revision":   func(s *wireScope, _ *statusevidence.ReadItem) { s.SpecRevision++ },
		"scope address":    func(s *wireScope, _ *statusevidence.ReadItem) { s.Address.ProjectID = "other" },
		"inventory subset": func(s *wireScope, _ *statusevidence.ReadItem) { s.ProtectedTargetsDigest = subsetDigest },
		"component name":   func(_ *wireScope, i *statusevidence.ReadItem) { i.ComponentID = "other" },
		"component kind":   func(_ *wireScope, i *statusevidence.ReadItem) { i.ComponentKind = "worker" },
		"removal revision": func(_ *wireScope, i *statusevidence.ReadItem) { i.RemovedAtRevision++ },
		"snapshot":         func(_ *wireScope, i *statusevidence.ReadItem) { i.SnapshotID = "another-snapshot" },
	} {
		t.Run(name, func(t *testing.T) {
			requestScope, requestItem := scope, item
			change(&requestScope, &requestItem)
			if _, _, ok := policy.resolve(requestScope, requestItem); ok {
				t.Fatal("resolved a retirement without its exact placement receipt")
			}
		})
	}
}

func TestFixedPlacementResolvesExactRouteRetirement(t *testing.T) {
	profile := fixedPlacementFixture()
	profile.RetiredRoutes = append(profile.RetiredRoutes, FixedPlacementRetiredRoute{
		RouteID: "front", RouteVersion: "v1", RemovedAtRevision: "5", Generation: "4", SpecRevision: "6",
	})
	policy := compileFixedPlacementFixture(t, profile)
	scope := wireScope{Address: wireAddress(profile.Address), ProtectedTargetsDigest: policy.targetsDigest}
	item := statusevidence.ReadItem{Kind: statusevidence.KindRetiredRoute, RouteID: "front", RouteVersion: "v1"}
	want := store.FenceTarget{Kind: "routes", TargetID: "routes-previous"}
	for _, tc := range []struct {
		name                 string
		generation, revision decimal
		removedAt            int64
		snapshot             string
		allowed              bool
	}{
		{"original episode", 3, 4, 2, "snapshot-1", true},
		{"different observations of one episode", 3, 4, 2, "snapshot-2", true},
		{"second episode", 4, 6, 5, "snapshot-3", true},
		{"first episode in second scope", 4, 6, 2, "snapshot-3", false},
		{"unknown removal revision", 3, 4, 3, "snapshot-1", false},
		{"different generation", 4, 4, 2, "snapshot-1", false},
		{"different revision", 3, 3, 2, "snapshot-1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requestScope, requestItem := scope, item
			requestScope.AssignmentGeneration, requestScope.SpecRevision = tc.generation, tc.revision
			requestItem.RemovedAtRevision, requestItem.SnapshotID = tc.removedAt, tc.snapshot
			target, coverage, ok := policy.resolve(requestScope, requestItem)
			if ok != tc.allowed || (ok && (target != want || coverage != "")) {
				t.Fatalf("resolve=(%v, %q, %t), want historical owner if allowed=%t", target, coverage, ok, tc.allowed)
			}
		})
	}

	profile.RetiredRoutes = nil
	policy = compileFixedPlacementFixture(t, profile)
	scope.AssignmentGeneration, scope.SpecRevision = 3, 4
	item.RemovedAtRevision, item.SnapshotID = 2, "snapshot-1"
	if _, _, ok := policy.resolve(scope, item); ok {
		t.Fatal("retirement resolved from topology alone")
	}
	item.Kind = statusevidence.KindRoute
	if target, _, ok := policy.resolve(scope, item); !ok || target != want {
		t.Fatalf("live route lookup without retirement scopes: %v %t", target, ok)
	}
}
