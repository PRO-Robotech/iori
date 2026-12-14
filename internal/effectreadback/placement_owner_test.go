// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/placementseal"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	fixedOwnerReader     = "spiffe://d6.test/reader/iori"
	fixedOtherReader     = "spiffe://d6.test/reader/other"
	fixedOwnerController = "fixed-controller"
	fixedOwnerRequestID  = "00000000-0000-4000-8000-000000000001"
)

type testPlacementSealer func(context.Context, string, []placementseal.Binding) error

func (seal testPlacementSealer) Seal(ctx context.Context, installation string, bindings []placementseal.Binding) error {
	return seal(ctx, installation, bindings)
}

func newTestPlacementSealer() testPlacementSealer {
	type bindingIdentity struct {
		installation string
		address      store.Address
		key          string
	}
	sealed := make(map[bindingIdentity]string)
	return func(_ context.Context, installation string, bindings []placementseal.Binding) error {
		for _, binding := range bindings {
			if digest, found := sealed[bindingIdentity{installation, binding.Address, binding.Key}]; found && digest != binding.Digest {
				return errors.New("placement binding conflict")
			}
		}
		for _, binding := range bindings {
			sealed[bindingIdentity{installation, binding.Address, binding.Key}] = binding.Digest
		}
		return nil
	}
}

func fixedOwnerFixture(t *testing.T) (ownerhttp.Config, transportTestCA, statusevidence.ReadRequest) {
	t.Helper()
	profiles, request := fixedOwnerInputs(t)
	handler, err := NewPlacementOwner(t.Context(), placementTestInstallation, 0, profiles, newTestPlacementSealer())
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	config := placementOwnerConfig(t, ca, handler.ServeHTTP)
	return config, ca, request
}

func fixedOwnerInputs(t *testing.T) ([]FixedPlacementProfile, statusevidence.ReadRequest) {
	t.Helper()
	targets := []store.FenceTarget{{Kind: "workloads", TargetID: "workloads-a"}, {Kind: "workloads", TargetID: "workloads-b"}}
	scope := testReadScope(t, targets)
	scope.AssignmentGeneration = 1
	scope.SpecRevision = 2
	address := FixedPlacementAddress{AccountID: scope.Address.AccountID, ProjectID: scope.Address.ProjectID,
		ApplicationID: scope.Address.ApplicationID, EnvironmentID: scope.Address.EnvironmentID}
	otherAddress := address
	otherAddress.EnvironmentID = "ien-00000000000000002"
	profiles := []FixedPlacementProfile{
		{Address: address, Readers: []string{fixedOwnerReader}, Controllers: []string{fixedOwnerController},
			Targets: targets, WorkloadTargetID: "workloads-a", RetiredWorkloads: []FixedPlacementRetiredWorkload{{
				ComponentID: "worker", ComponentKind: "worker", RemovedAtRevision: "2", SnapshotID: "removed-worker",
				Generation: "1", SpecRevision: "2", TargetID: "workloads-b", Slots: []FixedPlacementRetiredSlot{{
					TargetID: "workloads-b", ClusterID: "cluster", NamespaceUID: "ns", DeploymentUID: "worker-deployment",
				}},
			}}},
		{Address: otherAddress, Readers: []string{fixedOtherReader}, Controllers: []string{fixedOwnerController},
			Targets: targets, WorkloadTargetID: "workloads-a"},
	}
	items := []statusevidence.ReadItem{
		{ID: "item-a", Kind: statusevidence.KindInstances, ComponentID: "web", InstanceIDs: []string{"pod-a"},
			ObservedAt: time.Date(2026, time.December, 5, 10, 0, 0, 0, time.UTC)},
	}
	return profiles, statusevidence.ReadRequest{Scope: scope, ProtectedTargets: targets, Items: items}
}

func TestLocalFixedPlacementUsesSealedScope(t *testing.T) {
	profiles, request := fixedOwnerInputs(t)
	cfg := LocalPlacementConfig{InstallationID: placementTestInstallation, ReaderURI: fixedOwnerReader,
		Profiles: profiles, Catalogue: request.ProtectedTargets}
	ctx := t.Context()
	seal := newTestPlacementSealer()
	if resolver, planner, err := NewLocalPlacement(ctx, cfg, nil); err == nil || resolver != nil || planner != nil {
		t.Fatalf("local placement started without its seal: %v %v %v", resolver, planner, err)
	}
	resolver, planner, err := NewLocalPlacement(ctx, cfg, seal)
	if err != nil {
		t.Fatal(err)
	}
	query := service.AssignmentPlanQuery{Address: request.Scope.Address, ControllerSubjectID: fixedOwnerController, Generation: 1}
	plan, err := planner.PlanAssignment(ctx, query)
	if err != nil || plan.Outdated || !slices.Equal(plan.Targets, request.ProtectedTargets) {
		t.Fatalf("initial local assignment = %+v, %v", plan, err)
	}
	rows, err := resolver.ResolveReadTargets(ctx, request)
	if err != nil || !slices.Equal(rows, []TargetSelection{{ItemID: request.Items[0].ID, Target: plan.Targets[0]}}) {
		t.Fatalf("local read targets = %+v, %v", rows, err)
	}
	for _, other := range []store.Address{
		{AccountID: "foreign", ProjectID: query.Address.ProjectID, ApplicationID: query.Address.ApplicationID, EnvironmentID: query.Address.EnvironmentID},
		{AccountID: query.Address.AccountID, ProjectID: "foreign", ApplicationID: query.Address.ApplicationID, EnvironmentID: query.Address.EnvironmentID},
		{AccountID: query.Address.AccountID, ProjectID: query.Address.ProjectID, ApplicationID: "iap-00000000000000002", EnvironmentID: query.Address.EnvironmentID},
		store.Address(profiles[1].Address),
	} {
		foreignRead, foreignPlan := request, query
		foreignRead.Scope.Address, foreignPlan.Address = other, other
		if rows, err := resolver.ResolveReadTargets(ctx, foreignRead); err == nil || len(rows) != 0 {
			t.Fatalf("local resolver exposed %v: %+v, %v", other, rows, err)
		}
		if _, err := planner.PlanAssignment(ctx, foreignPlan); err == nil {
			t.Fatalf("local planner exposed %v", other)
		}
	}
	retired := request
	retired.Items = []statusevidence.ReadItem{{ID: "retired", Kind: statusevidence.KindRetiredWorkload,
		ComponentID: "worker", ComponentKind: "worker", SnapshotID: "removed-worker", RemovedAtRevision: 2}}
	if rows, err := resolver.ResolveReadTargets(ctx, retired); err != nil || len(rows) != 1 ||
		rows[0].Target != plan.Targets[1] || rows[0].CoverageDigest == "" {
		t.Fatalf("local historical target = %+v, %v", rows, err)
	}
	retired.Scope.SpecRevision++
	if rows, err := resolver.ResolveReadTargets(ctx, retired); err == nil || len(rows) != 0 {
		t.Fatalf("local history resolved under a different revision: %+v, %v", rows, err)
	}
	remapped := cfg
	remapped.Profiles = slices.Clone(cfg.Profiles)
	remapped.Profiles[0].WorkloadTargetID = "workloads-b"
	if resolver, planner, err := NewLocalPlacement(ctx, remapped, seal); err == nil || resolver != nil || planner != nil {
		t.Fatalf("local placement remapped sealed topology: %v %v %v", resolver, planner, err)
	}
}

func TestNewPlacementOwnerRequiresSeal(t *testing.T) {
	profiles := []FixedPlacementProfile{fixedPlacementFixture()}
	if handler, err := NewPlacementOwner(t.Context(), placementTestInstallation, 0, profiles, nil); err == nil || handler != nil {
		t.Fatalf("owner started without a sealer: %v, %v", handler, err)
	}
	unavailable := errors.New("seal unavailable")
	seal := testPlacementSealer(func(_ context.Context, _ string, _ []placementseal.Binding) error { return unavailable })
	if handler, err := NewPlacementOwner(t.Context(), placementTestInstallation, 0, profiles, seal); !errors.Is(err, unavailable) || handler != nil {
		t.Fatalf("owner started after seal failure: %v, %v", handler, err)
	}
}

func TestPlacementSealNormalizesProfiles(t *testing.T) {
	profile := fixedPlacementFixture()
	later := profile.RetiredWorkloads[0]
	later.SnapshotID, later.Generation, later.SpecRevision = "later-snapshot", "4", "5"
	profile.RetiredWorkloads = append(profile.RetiredWorkloads, later)
	profile.RetiredRoutes = append(profile.RetiredRoutes, FixedPlacementRetiredRoute{
		RouteID: "front", RouteVersion: "v1", RemovedAtRevision: "5", Generation: "4", SpecRevision: "5",
	})
	other := fixedPlacementFixture()
	other.Address.EnvironmentID = "ien-00000000000000002"
	other.Routes, other.RetiredRoutes, other.RetiredWorkloads = nil, nil, nil

	var calls [][]placementseal.Binding
	seal := testPlacementSealer(func(ctx context.Context, installation string, bindings []placementseal.Binding) error {
		if ctx != t.Context() || installation != placementTestInstallation {
			t.Fatal("seal did not receive the startup context and installation")
		}
		calls = append(calls, slices.Clone(bindings))
		return nil
	})
	if _, err := NewPlacementOwner(t.Context(), placementTestInstallation, 0, []FixedPlacementProfile{profile, other}, seal); err != nil {
		t.Fatal(err)
	}
	profile.Readers = []string{"spiffe://d6.test/reader/replacement"}
	profile.Controllers = []string{"controller-replacement"}
	slices.Reverse(profile.Targets)
	slices.Reverse(profile.Routes)
	slices.Reverse(profile.RetiredRoutes)
	slices.Reverse(profile.RetiredWorkloads)
	slices.Reverse(profile.RetiredWorkloads[0].Slots)
	other.Routes, other.RetiredWorkloads = []FixedPlacementRoute{}, []FixedPlacementRetiredWorkload{}
	if _, err := NewPlacementOwner(t.Context(), placementTestInstallation, 0, []FixedPlacementProfile{other, profile}, seal); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || len(calls[0]) != 7 || !slices.Equal(calls[0], calls[1]) {
		t.Fatalf("normalization changed seal bindings: %+v", calls)
	}
}

func TestPlacementSealAppendsRetiredRoutesToExistingTopology(t *testing.T) {
	profile := fixedPlacementFixture()
	history := profile.RetiredRoutes
	profile.RetiredRoutes = nil
	policy := compileFixedPlacementFixture(t, profile)
	legacy, err := fixedPlacementBindings(map[wireAddress]*fixedPlacement{policy.address: policy})
	if err != nil {
		t.Fatal(err)
	}
	profile.RetiredRoutes = history
	policy = compileFixedPlacementFixture(t, profile)
	current, err := fixedPlacementBindings(map[wireAddress]*fixedPlacement{policy.address: policy})
	if err != nil {
		t.Fatal(err)
	}
	want, err := placementSealBinding(policy.address, "route-retirement-scope", fixedRetiredRouteKey{
		Ref: selectorRef{ID: "front", Version: "v1"}, RemovedAtRevision: 2, Generation: 3, Revision: 4,
	}, store.FenceTarget{Kind: "routes", TargetID: "routes-previous"})
	if err != nil {
		t.Fatal(err)
	}
	if len(current) != len(legacy)+1 || !slices.Contains(current, want) {
		t.Fatalf("expected one exact retirement binding, legacy=%v current=%v", legacy, current)
	}
	for _, binding := range legacy {
		if !slices.Contains(current, binding) {
			t.Fatalf("existing placement binding changed: %v", binding)
		}
	}
}

func TestNewPlacementOwnerRejectsChangedSealedFacts(t *testing.T) {
	for name, change := range map[string]func(*FixedPlacementProfile){
		"workload owner with same inventory": func(p *FixedPlacementProfile) { p.WorkloadTargetID = "workloads-previous" },
		"job owner with same inventory":      func(p *FixedPlacementProfile) { p.JobTargetID = "jobs-previous" },
		"route owners with same inventory": func(p *FixedPlacementProfile) {
			p.Routes[0].TargetID, p.Routes[1].TargetID = p.Routes[1].TargetID, p.Routes[0].TargetID
		},
		"new target": func(p *FixedPlacementProfile) {
			p.Targets = append(p.Targets, store.FenceTarget{Kind: "jobs", TargetID: "new-job-target"})
		},
		"alternative snapshot in same scope": func(p *FixedPlacementProfile) { p.RetiredWorkloads[0].SnapshotID = "alternative-snapshot" },
		"later snapshot with incomplete coverage": func(p *FixedPlacementProfile) {
			retired := &p.RetiredWorkloads[0]
			retired.Generation, retired.SpecRevision, retired.SnapshotID = "4", "5", "alternative-snapshot"
			retired.Slots = retired.Slots[:1]
		},
		"later snapshot with different owner": func(p *FixedPlacementProfile) {
			retired := &p.RetiredWorkloads[0]
			retired.SpecRevision, retired.SnapshotID, retired.TargetID = "5", "alternative-snapshot", "workloads-current"
		},
	} {
		t.Run(name, func(t *testing.T) {
			profile := fixedPlacementFixture()
			profile.Targets = append(profile.Targets, store.FenceTarget{Kind: "jobs", TargetID: "jobs-previous"})
			seal := newTestPlacementSealer()
			if _, err := NewPlacementOwner(t.Context(), placementTestInstallation, 0, []FixedPlacementProfile{profile}, seal); err != nil {
				t.Fatal(err)
			}
			change(&profile)
			if handler, err := NewPlacementOwner(t.Context(), placementTestInstallation, 0, []FixedPlacementProfile{profile}, seal); err == nil || handler != nil {
				t.Fatalf("restarted owner accepted conflicting placement: %v, %v", handler, err)
			}
		})
	}
}

func TestNewPlacementOwnerSealsLaterScopesForSameEpisode(t *testing.T) {
	profile := fixedPlacementFixture()
	seal := newTestPlacementSealer()
	if _, err := NewPlacementOwner(t.Context(), placementTestInstallation, 0, []FixedPlacementProfile{profile}, seal); err != nil {
		t.Fatal(err)
	}
	retired := &profile.RetiredWorkloads[0]
	retired.Generation, retired.SpecRevision, retired.SnapshotID = "4", "5", "later-snapshot"
	slices.Reverse(retired.Slots)
	if _, err := NewPlacementOwner(t.Context(), placementTestInstallation, 0, []FixedPlacementProfile{profile}, seal); err != nil {
		t.Fatalf("restarted owner refused a later snapshot with the same coverage: %v", err)
	}
}

func TestFixedPlacementOwnerInteroperatesWithGoClients(t *testing.T) {
	config, ca, request := fixedOwnerFixture(t)
	planner, err := NewAssignmentPlanner(placementTestInstallation, config, request.ProtectedTargets)
	if err != nil {
		t.Fatal(err)
	}
	query := service.AssignmentPlanQuery{Address: request.Scope.Address, ControllerSubjectID: fixedOwnerController, Generation: 1}
	plan, err := planner.PlanAssignment(t.Context(), query)
	if err != nil || plan.Generation != 1 || plan.Revision != 0 || plan.Outdated || !slices.Equal(plan.Targets, request.ProtectedTargets) {
		t.Fatalf("initial assignment failed: %+v, %v", plan, err)
	}
	pinned := query
	pinned.Latest = &store.AssignmentRecord{ControllerSubjectID: query.ControllerSubjectID, Generation: query.Generation,
		Targets: plan.Targets, TargetsDigest: request.Scope.ProtectedTargetsDigest}
	pinned.Active = pinned.Latest
	pinned.PinnedTargetsDigest = pinned.Latest.TargetsDigest
	rechecked, err := planner.PlanAssignment(t.Context(), pinned)
	if err != nil || rechecked.Outdated || !slices.Equal(rechecked.Targets, plan.Targets) {
		t.Fatalf("pinned assignment failed: %+v, %v", rechecked, err)
	}
	client, err := NewPlacement(placementTestInstallation, config)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := client.ResolveReadTargets(t.Context(), request)
	if err != nil || !slices.Equal(rows, []TargetSelection{{ItemID: request.Items[0].ID, Target: plan.Targets[0]}}) {
		t.Fatalf("read target resolution failed: %+v, %v", rows, err)
	}
	historical := request
	historical.Items = []statusevidence.ReadItem{{ID: "retired", Kind: statusevidence.KindRetiredWorkload,
		ComponentID: "worker", ComponentKind: "worker", SnapshotID: "removed-worker", RemovedAtRevision: 2}}
	coverage, err := jcsDigest([]byte(`[{"clusterId":"cluster","deploymentUid":"worker-deployment","namespaceUid":"ns","targetId":"workloads-b"}]`))
	if err != nil {
		t.Fatal(err)
	}
	rows, err = client.ResolveReadTargets(t.Context(), historical)
	if err != nil || !slices.Equal(rows, []TargetSelection{{ItemID: "retired", Target: plan.Targets[1], CoverageDigest: coverage}}) {
		t.Fatalf("historical workload resolution failed: %+v, %v", rows, err)
	}
	historical.Scope.SpecRevision++
	if rows, err := client.ResolveReadTargets(t.Context(), historical); err == nil || len(rows) != 0 {
		t.Fatalf("history resolved under a different revision: %+v, %v", rows, err)
	}
	config.ClientCertificate = ca.issue(t, x509.ExtKeyUsageClientAuth, "", fixedOtherReader)
	wrongPeer, err := NewPlacement(placementTestInstallation, config)
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := wrongPeer.ResolveReadTargets(t.Context(), request); err == nil || len(rows) != 0 {
		t.Fatalf("peer for the other environment resolved targets: %+v, %v", rows, err)
	}
	request.Scope.Address.EnvironmentID = "ien-00000000000000002"
	if rows, err := wrongPeer.ResolveReadTargets(t.Context(), request); err != nil || len(rows) != 1 {
		t.Fatalf("other peer failed in its own environment: %+v, %v", rows, err)
	}
	if rows, err := client.ResolveReadTargets(t.Context(), request); err == nil || len(rows) != 0 {
		t.Fatalf("first peer resolved targets across environments: %+v, %v", rows, err)
	}
}

func TestFixedPlacementOwnerRejectsMalformedPlan(t *testing.T) {
	config, ca, request := fixedOwnerFixture(t)
	scope, ok := assignmentScope(placementTestInstallation, service.AssignmentPlanQuery{
		Address: request.Scope.Address, ControllerSubjectID: fixedOwnerController, Generation: 1,
	})
	if !ok {
		t.Fatal("invalid assignment scope fixture")
	}
	raw := func(state string) string {
		digest, err := jcsDigest([]byte(state))
		if err != nil {
			t.Fatal(err)
		}
		return fixedOwnerMarshal(t, assignmentPlannerObservedRequest{Version: 1, RequestID: fixedOwnerRequestID,
			Scope: scope, State: json.RawMessage(state), StateDigest: digest})
	}
	valid := raw(`{"routeRetirements":[]}`)
	scope.SpecRevision = 2
	const declaration = `{"digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","components":[{"componentId":"front","kind":"web"}]}`
	declared := raw(`{"routeRetirements":[],"desired":` + declaration + `}`)
	scope.SpecRevision = 0
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"valid", valid, http.StatusOK},
		{"valid declaration", declared, http.StatusOK},
		{"reordered state with original digest", strings.Replace(declared, `{"routeRetirements":[],"desired":`+declaration+`}`, `{"desired":`+declaration+`,"routeRetirements":[]}`, 1), http.StatusOK},
		{"missing zero revision", strings.Replace(valid, `,"specRevision":"0"`, "", 1), http.StatusBadRequest},
		{"noncanonical revision", strings.Replace(valid, `"specRevision":"0"`, `"specRevision":"00"`, 1), http.StatusBadRequest},
		{"explicit empty pin", strings.Replace(valid, `"specRevision":"0"`, `"specRevision":"0","pinnedTargetsDigest":""`, 1), http.StatusBadRequest},
		{"duplicate nested field", strings.Replace(valid, `"routeRetirements":[]`, `"routeRetirements":[],"routeRetirements":[]`, 1), http.StatusBadRequest},
		{"missing required state array", raw(`{}`), http.StatusBadRequest},
		{"explicit false overflow marker", raw(`{"routeRetirements":[],"moreWorkloadRetirements":false}`), http.StatusBadRequest},
		{"explicit empty optional array", raw(`{"routeRetirements":[],"workloadRetirements":[]}`), http.StatusBadRequest},
		{"altered state with original digest", strings.Replace(declared, `"componentId":"front"`, `"componentId":"other"`, 1), http.StatusBadRequest},
		{"skipped first generation", strings.Replace(valid, `"generation":"1"`, `"generation":"2"`, 1), http.StatusBadRequest},
		{"unapproved controller", strings.Replace(valid, fixedOwnerController, "other-controller", 1), http.StatusServiceUnavailable},
		{"wrong installation", strings.Replace(valid, `"installationId":"`+placementTestInstallation+`"`, `"installationId":"other-installation"`, 1), http.StatusForbidden},
		{"mismatched UUID variant", strings.Replace(valid, fixedOwnerRequestID, "00000000-0000-4000-7000-000000000001", 1), http.StatusBadRequest},
		{"body exceeds limit", valid + strings.Repeat(" ", maxOwnerBodyBytes), http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixedOwnerPost(t, config, assignmentPlanPath, tc.body, tc.status)
		})
	}
	for _, uris := range [][]string{{fixedOwnerReader, fixedOtherReader}, {fixedOwnerReader + "#"}} {
		config.ClientCertificate = ca.issue(t, x509.ExtKeyUsageClientAuth, "", uris...)
		fixedOwnerPost(t, config, assignmentPlanPath, valid, http.StatusForbidden)
	}
}

func TestFixedPlacementOwnerRejectsEntireResolutionBatch(t *testing.T) {
	config, _, request := fixedOwnerFixture(t)
	scope, err := newWireScope(placementTestInstallation, request.Scope)
	if err != nil {
		t.Fatal(err)
	}
	selector, err := selectorFor(request.Items[0], request.Scope.SpecRevision)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := marshalPlacementItem(selector)
	if err != nil {
		t.Fatal(err)
	}
	const selectorJSON = `{"componentId":"web","instanceIds":["pod-a"],"observedAt":"2026-12-05T10:00:00.000000000Z"}`
	newItem := func(id, kind, data string) json.RawMessage {
		item := placementItem{ItemID: id, Kind: kind, Selector: json.RawMessage(data)}
		digest, err := jcsDigest([]byte(fixedOwnerMarshal(t, item)))
		if err != nil {
			t.Fatal(err)
		}
		item.SelectorDigest = digest
		return json.RawMessage(fixedOwnerMarshal(t, item))
	}
	packet := placementRequest{Version: 1, RequestID: fixedOwnerRequestID, Scope: scope, Items: []json.RawMessage{raw}}
	fixedOwnerPost(t, config, placementPath, fixedOwnerMarshal(t, packet), http.StatusOK)
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"duplicate item", string(raw), http.StatusBadRequest},
		{"altered selector with original digest", strings.Replace(string(newItem("item-b", "instances", selectorJSON)), "pod-a", "pod-b", 1), http.StatusBadRequest},
		{"correct digest but invalid calendar date", string(newItem("item-b", "instances", strings.Replace(selectorJSON, "12-05", "02-31", 1))), http.StatusBadRequest},
		{"correct digest but repeated instance id", string(newItem("item-b", "instances", strings.Replace(selectorJSON, `"pod-a"`, `"pod-a","pod-a"`, 1))), http.StatusBadRequest},
		{"correct digest but invalid retired route revision", string(newItem("item-b", "retired_route", `{"ref":{"id":"front","version":"v1"},"removedAtRevision":"3","destinationSnapshotId":"snapshot"}`)), http.StatusBadRequest},
		{"legal selector with no configured owner", string(newItem("item-b", "route", `{"componentId":"web","ref":{"id":"front","version":"v1"},"destinationSnapshotId":"snapshot"}`)), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := packet
			bad.Items = []json.RawMessage{raw, json.RawMessage(tc.body)}
			fixedOwnerPost(t, config, placementPath, fixedOwnerMarshal(t, bad), tc.status)
		})
	}
	wrongPin := packet
	wrongPin.Scope.ProtectedTargetsDigest = "sha256:" + strings.Repeat("0", 64)
	fixedOwnerPost(t, config, placementPath, fixedOwnerMarshal(t, wrongPin), http.StatusServiceUnavailable)
	empty := packet
	empty.Items = []json.RawMessage{}
	fixedOwnerPost(t, config, placementPath, fixedOwnerMarshal(t, empty), http.StatusBadRequest)
	overLimit := packet
	overLimit.Items = make([]json.RawMessage, maxBatchItems+1)
	for index := range overLimit.Items {
		overLimit.Items[index] = newItem(fmt.Sprintf("item-%d", index), "instances", selectorJSON)
	}
	fixedOwnerPost(t, config, placementPath, fixedOwnerMarshal(t, overLimit), http.StatusBadRequest)
	overLimit.Items = overLimit.Items[:maxBatchItems]
	fixedOwnerPost(t, config, placementPath, fixedOwnerMarshal(t, overLimit), http.StatusOK)
}

func fixedOwnerMarshal(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func fixedOwnerPost(t *testing.T, config ownerhttp.Config, path, body string, status int) {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: config.RootCAs, Certificates: []tls.Certificate{config.ClientCertificate},
	}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, config.Origin+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != status || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("HTTP %d, want %d: %s (%v)", resp.StatusCode, status, data, err)
	}
	if status != http.StatusOK && (json.Valid(data) || strings.Contains(string(data), "item-a")) {
		t.Fatalf("failed packet returned partial results: %s", data)
	}
}
