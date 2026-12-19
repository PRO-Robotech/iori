// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestAuthorityChecksFreshAssignmentAndApprovedRender(t *testing.T) {
	ctx := t.Context()
	const controller = "sa-controller"
	key := workloadfence.Key{InstallationID: "fixture", OwnerID: "owner", TargetID: "slot-owner",
		Address: store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	object := workloadfence.Object{Namespace: key.Address.AccountID, NamespaceUID: "ns-uid", ClusterID: "cluster", Name: "slot", UID: "uid"}
	inventory, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}, {Kind: "routes", TargetID: "edge"}})
	if !ok {
		t.Fatal("invalid inventory fixture")
	}
	pair := workloadfence.Pair{Generation: 4, Revision: 2, TargetsDigest: digest}
	exact := &ioriv1.ControllerTarget{ProtectedTargetsDigest: digest, PlanState: "usable",
		Target: &ioriv1.ControllerTargetSummary{Generation: 4, Mode: "active", Revision: proto.Int64(2),
			Address: &ioriv1.EnvironmentAddress{AccountId: key.Address.AccountID, ProjectId: key.Address.ProjectID,
				ApplicationId: key.Address.ApplicationID, EnvironmentId: key.Address.EnvironmentID}},
		Current: &ioriv1.SpecSnapshot{Revision: 2, SpecDigest: digest, Spec: &ioriv1.ApplicationSpec{}},
		TrustedBuildState: &ioriv1.TrustedBuildState{Mode: "base", Generation: 2, AssignmentGeneration: 4,
			RequiredPlatforms: []string{"linux/amd64"}}}
	for _, target := range inventory {
		exact.ProtectedTargets = append(exact.ProtectedTargets, &ioriv1.FenceTarget{Kind: target.Kind, TargetId: target.TargetID})
	}
	source := &targetFixture{Controller: controller, Account: key.Address.AccountID, reply: exact}
	planCalls, renderCalls := 0, 0
	planFixture := func(query effectreadback.WorkloadPlanQuery) *effectreadback.WorkloadPlan {
		now := time.Now().UTC()
		return &effectreadback.WorkloadPlan{Scope: query.Scope, ComponentID: query.ComponentID, MeasuredAt: now, ReadAt: now,
			Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}, ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID}
	}
	changePlan := func(_ *effectreadback.WorkloadPlan) {}
	plans := fakePlanReader(func(_ context.Context, query effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
		planCalls++
		if query.Scope.Address != key.Address || query.Scope.ProtectedTargetsDigest != digest ||
			!slices.Equal(query.ProtectedTargets, inventory) {
			t.Fatal("plan requested outside the current exact assignment")
		}
		plan := planFixture(query)
		changePlan(plan)
		return plan, nil
	})
	renderer := fakeRenderer(func(_ context.Context, got workloadfence.Key, target *ioriv1.ControllerTarget,
		plan *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error) {
		renderCalls++
		if got != key || !proto.Equal(target, exact) || plan.ComponentID != "web" {
			t.Fatal("renderer received unexpected inputs")
		}
		return workloadfence.WorkloadChange{Replicas: 2, Template: json.RawMessage(`{"spec":{}}`)}, nil
	})
	config := AuthorityConfig{Key: key, Object: object, ControllerID: controller, ComponentID: "web", Targets: source, Plans: plans, Renderer: renderer}
	authority, err := NewAuthority(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.ControllerTarget)
		want error
	}{
		{"valid active target", func(*ioriv1.ControllerTarget) {}, nil},
		{"pending target", func(r *ioriv1.ControllerTarget) { r.Target.Mode = "pending_barrier" }, workloadfence.ErrDenied},
		{"superseded controller generation", func(r *ioriv1.ControllerTarget) { r.Target.Generation++ }, workloadfence.ErrStale},
		{"wrong tenant", func(r *ioriv1.ControllerTarget) { r.Target.Address.AccountId = "foreign" }, workloadfence.ErrUnavailable},
		{"outdated placement", func(r *ioriv1.ControllerTarget) { r.PlanState = "outdated" }, workloadfence.ErrStale},
		{"inventory response contradicts digest", func(r *ioriv1.ControllerTarget) { r.ProtectedTargets = r.ProtectedTargets[1:] }, workloadfence.ErrUnavailable},
		{"contradictory exact spec", func(r *ioriv1.ControllerTarget) { r.Current.Revision++ }, workloadfence.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source.reply = proto.CloneOf(exact)
			tc.edit(source.reply)
			if err := authority.AuthorizeGate(ctx, workloadfence.OpenGate, key, pair, controller); !errors.Is(err, tc.want) {
				t.Fatalf("gate admission = %v, want %v", err, tc.want)
			}
			if tc.name == "pending target" {
				if err := authority.AuthorizeGate(ctx, workloadfence.PrepareGate, key, pair, controller); err != nil {
					t.Fatalf("pending target could not close its fence: %v", err)
				}
			}
		})
	}
	source.reply = proto.CloneOf(exact)
	base, err := authority.AuthorizeBaseAdmission(ctx, key, pair, controller)
	if err != nil || base != (workloadfence.BaseAdmission{Key: key, Pair: pair, ControllerIdentity: controller, PolicyGeneration: 2}) {
		t.Fatalf("active base admission = %+v, %v", base, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.ControllerTarget)
	}{
		{"missing state", func(r *ioriv1.ControllerTarget) { r.TrustedBuildState = nil }},
		{"closed legacy policy", func(r *ioriv1.ControllerTarget) {
			r.TrustedBuildState.Mode, r.TrustedBuildState.PolicyId, r.TrustedBuildState.PolicyRevision = "closed", "trusted", "p1"
		}},
		{"trusted effects not admitted", func(r *ioriv1.ControllerTarget) { r.TrustedBuildState.Mode = "trusted" }},
		{"unknown state", func(r *ioriv1.ControllerTarget) { r.TrustedBuildState.Mode = "other" }},
		{"different assignment", func(r *ioriv1.ControllerTarget) { r.TrustedBuildState.AssignmentGeneration++ }},
		{"negative policy generation", func(r *ioriv1.ControllerTarget) { r.TrustedBuildState.Generation = -1 }},
		{"policy digest in base mode", func(r *ioriv1.ControllerTarget) { r.TrustedBuildState.PolicyDigest = digest }},
		{"missing platforms", func(r *ioriv1.ControllerTarget) { r.TrustedBuildState.RequiredPlatforms = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source.reply = proto.CloneOf(exact)
			tc.edit(source.reply)
			if _, err := authority.AuthorizeBaseAdmission(ctx, key, pair, controller); !errors.Is(err, workloadfence.ErrUnavailable) {
				t.Fatalf("new admission accepted an invalid policy state: %v", err)
			}
			if err := authority.AuthorizeGate(ctx, workloadfence.PrepareGate, key, pair, controller); err != nil {
				t.Fatalf("invalid admission prevented closing: %v", err)
			}
		})
	}
	source.reply = proto.CloneOf(exact)
	source.reply.Target.Mode = "pending_barrier"
	if _, err := authority.AuthorizeBaseAdmission(ctx, key, pair, controller); !errors.Is(err, workloadfence.ErrDenied) {
		t.Fatalf("pending assignment could open on base policy: %v", err)
	}
	source.reply = exact
	source.err = status.Error(codes.PermissionDenied, "fixture controller token revoked")
	if err := authority.AuthorizeGate(ctx, workloadfence.OpenGate, key, pair, controller); !errors.Is(err, workloadfence.ErrDenied) {
		t.Fatalf("revoked token returned %v", err)
	}
	source.err = nil
	request := workloadfence.WorkRequest{ID: "apply", ControllerIdentity: controller, ComponentID: "web", Pair: pair}
	for _, change := range []func(*effectreadback.WorkloadPlan){
		func(p *effectreadback.WorkloadPlan) { p.ClusterID = "other-cluster" },
		func(p *effectreadback.WorkloadPlan) { p.Scope.SpecRevision++ },
		func(p *effectreadback.WorkloadPlan) {
			p.MeasuredAt = p.ReadAt.Add(-10 * time.Second)
			p.ReadAt = p.MeasuredAt
		},
	} {
		changePlan = change
		if _, err := authority.LoadChange(ctx, key, request); !errors.Is(err, workloadfence.ErrUnavailable) || renderCalls != 0 {
			t.Fatalf("inexact workload plan reached rendering: %v, %d renders", err, renderCalls)
		}
	}
	changePlan = func(*effectreadback.WorkloadPlan) {}
	if change, err := authority.LoadChange(ctx, key, request); err != nil || change.Retire || change.Replicas != 2 || renderCalls != 1 || planCalls != 4 {
		t.Fatalf("render result %v, renders=%d plans=%d: %v", change, renderCalls, planCalls, err)
	}
	config.ControllerID = "unbound-controller"
	if _, err := NewAuthority(config); !errors.Is(err, workloadfence.ErrInvalid) {
		t.Fatalf("controller remapping without a transport identity: %v", err)
	}
}

type discoverySlotRPC struct {
	ioriv1.InternalControllerServiceClient
	initial, after  *ioriv1.ControllerTarget
	failure, second error
	calls           int
}

func (r *discoverySlotRPC) GetTarget(_ context.Context, _ *ioriv1.GetTargetRequest, _ ...grpc.CallOption) (*ioriv1.ControllerTarget, error) {
	r.calls++
	if r.calls == 1 {
		return r.initial, r.failure
	}
	return r.after, r.second
}

func TestInstallationWorkloadAuthorityPinsHomeAndExactTarget(t *testing.T) {
	const controller, home = "controller", "installation-account"
	key := workloadfence.Key{InstallationID: "fixture", OwnerID: "owner", TargetID: "workload-slot",
		Address: store.Address{AccountID: "personal-account", ProjectID: "project",
			ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	object := workloadfence.Object{Namespace: key.Address.AccountID, NamespaceUID: "namespace-uid",
		ClusterID: "cluster", Name: "worker", UID: "deployment-uid"}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	if !ok {
		t.Fatal("invalid fixture owner")
	}
	pair := workloadfence.Pair{Generation: 1, Revision: 1, TargetsDigest: digest}
	live := &ioriv1.ControllerTarget{
		ProtectedTargets:       []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: key.TargetID}},
		ProtectedTargetsDigest: digest, PlanState: "usable",
		Target: &ioriv1.ControllerTargetSummary{Generation: 1, Mode: "pending_barrier", Revision: proto.Int64(1),
			Address: &ioriv1.EnvironmentAddress{AccountId: key.Address.AccountID, ProjectId: key.Address.ProjectID,
				ApplicationId: key.Address.ApplicationID, EnvironmentId: key.Address.EnvironmentID}},
		Current: &ioriv1.SpecSnapshot{Revision: 1, SpecDigest: digest, Spec: &ioriv1.ApplicationSpec{
			Components: []*ioriv1.ComponentSpec{{ComponentId: "worker", Kind: "worker"}},
		}},
	}
	reader := &targetFixture{Controller: controller, Account: home, reply: live}
	config := AuthorityConfig{Key: key, Object: object, ControllerID: controller, ComponentID: "worker", Targets: reader,
		Plans: fakePlanReader(func(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
			t.Fatal("gate authorization reached the plan owner")
			return nil, nil
		}),
		Renderer: fakeRenderer(func(context.Context, workloadfence.Key, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error) {
			t.Fatal("gate authorization reached the renderer")
			return workloadfence.WorkloadChange{}, nil
		}),
	}
	if _, err := NewAuthority(config); !errors.Is(err, workloadfence.ErrInvalid) {
		t.Fatalf("a foreign transport was implicitly accepted: %v", err)
	}
	config.ControllerHomeAccountID = home
	authority, err := NewAuthority(config)
	if err != nil {
		t.Fatal(err)
	}
	check := func(got workloadfence.Key, generation workloadfence.Pair, want error) {
		t.Helper()
		if err := authority.AuthorizeGate(t.Context(), workloadfence.PrepareGate, got, generation, controller); !errors.Is(err, want) {
			t.Fatalf("installation gate admission = %v, want %v", err, want)
		}
	}
	check(key, pair, nil)
	t.Run("only an authenticated empty V20 conflict can be confirmed inside a bounded slot read", func(t *testing.T) {
		conflict := apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", "private details", "reread_target", false)
		next := proto.CloneOf(live)
		next.Target.Mode, next.Target.Revision, next.Current.Revision = "active", proto.Int64(2), 2
		for _, tc := range []struct {
			name                      string
			initial, after            *ioriv1.ControllerTarget
			failure, second           error
			ordinary, open, unbounded bool
			calls                     int
			want                      error
			advanced                  bool
		}{
			{name: "confirmed", failure: conflict, after: next, calls: 2, want: workloadfence.ErrStale, advanced: true},
			{name: "same revision cannot proceed", failure: conflict, after: live, calls: 2, want: workloadfence.ErrStale},
			{name: "second conflict", failure: conflict, second: conflict, calls: 2, want: workloadfence.ErrUnavailable},
			{name: "revoked", failure: conflict, second: status.Error(codes.PermissionDenied, "revoked"), calls: 2, want: workloadfence.ErrDenied},
			{name: "bare", failure: status.Error(codes.Aborted, "conflict"), calls: 1, want: workloadfence.ErrUnavailable},
			{name: "other action", failure: apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", "other", "retry_same_request", false), calls: 1, want: workloadfence.ErrUnavailable},
			{name: "partial", initial: live, failure: conflict, calls: 1, want: workloadfence.ErrUnavailable},
			{name: "effect", ordinary: true, failure: conflict, calls: 1, want: workloadfence.ErrUnavailable},
			{name: "open", open: true, failure: conflict, calls: 1, want: workloadfence.ErrUnavailable},
			{name: "unbounded", unbounded: true, failure: conflict, calls: 1, want: workloadfence.ErrUnavailable},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rpc := &discoverySlotRPC{initial: tc.initial, after: tc.after, failure: tc.failure, second: tc.second}
				cfg := config
				cfg.Targets = &Client{controllerID: controller, accountID: home, targets: rpc, timeout: time.Second}
				gate, err := NewAuthority(cfg)
				if err != nil {
					t.Fatal(err)
				}
				ctx := context.Background()
				if !tc.unbounded {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(t.Context(), time.Second)
					defer cancel()
				}
				if !tc.ordinary {
					ctx = WithInstallationDiscoveryReadRetries(ctx)
				}
				action := workloadfence.PrepareGate
				if tc.open {
					action = workloadfence.OpenGate
				}
				err = gate.AuthorizeGate(ctx, action, key, pair, controller)
				observed := DiscoverySlotAdvance(err)
				if !errors.Is(err, tc.want) || rpc.calls != tc.calls || (observed != nil) != tc.advanced || (tc.advanced && !proto.Equal(observed, next)) {
					t.Fatalf("gate failure %v, calls %d, observed advance %t", err, rpc.calls, observed != nil)
				}
			})
		}
	})
	t.Run("advance is local discovery evidence only", func(t *testing.T) {
		defer func() { reader.reply = live }()
		next := proto.CloneOf(live)
		next.Target.Mode, next.Target.Revision, next.Current.Revision = "active", proto.Int64(2), 2
		reader.reply = next
		ctx := WithInstallationDiscoveryReadRetries(t.Context())
		failed := authority.AuthorizeGate(ctx, workloadfence.PrepareGate, key, pair, controller)
		if !errors.Is(failed, workloadfence.ErrStale) || failed.Error() != workloadfence.ErrStale.Error() ||
			!proto.Equal(DiscoverySlotAdvance(failed), next) || DiscoverySlotAdvance(errors.Join(failed, workloadfence.ErrDenied)) != nil {
			t.Fatal("only an unambiguous stale discovery check can carry the isolated target")
		}
		copy := DiscoverySlotAdvance(failed)
		copy.Target.Mode = "other"
		if !proto.Equal(DiscoverySlotAdvance(failed), next) {
			t.Fatal("shared discovery snapshot")
		}
		for _, ordinary := range []error{
			authority.AuthorizeGate(t.Context(), workloadfence.PrepareGate, key, pair, controller),
			authority.AuthorizeGate(ctx, workloadfence.OpenGate, key, pair, controller),
		} {
			if ordinary != workloadfence.ErrStale || DiscoverySlotAdvance(ordinary) != nil {
				t.Fatal("advance escaped read-only discovery")
			}
		}
		for name, change := range map[string]func(*ioriv1.ControllerTarget){
			"generation": func(v *ioriv1.ControllerTarget) { v.Target.Generation++ },
			"digest":     func(v *ioriv1.ControllerTarget) { v.ProtectedTargetsDigest = "sha256:" + strings.Repeat("f", 64) },
			"pending":    func(v *ioriv1.ControllerTarget) { v.Target.Mode = "pending_barrier" },
			"plan":       func(v *ioriv1.ControllerTarget) { v.PlanState = "expired" },
			"snapshot":   func(v *ioriv1.ControllerTarget) { v.Current.Revision = 1 },
			"scope":      func(v *ioriv1.ControllerTarget) { v.Target.Address.AccountId = "other" },
		} {
			reader.reply = proto.CloneOf(next)
			change(reader.reply)
			got := authority.AuthorizeGate(ctx, workloadfence.PrepareGate, key, pair, controller)
			if got == nil || DiscoverySlotAdvance(got) != nil {
				t.Errorf("%s yielded an advance", name)
			}
		}
	})

	reader.Account = "different-home"
	check(key, pair, workloadfence.ErrDenied)
	reader.Account = home
	reader.Controller = "another-controller"
	check(key, pair, workloadfence.ErrDenied)
	reader.Controller = controller
	reader.err = status.Error(codes.NotFound, "grant revoked")
	check(key, pair, workloadfence.ErrDenied)
	reader.err = nil

	other := key
	other.Address.ProjectID = "other-project"
	check(other, pair, workloadfence.ErrDenied)
	reader.reply = proto.CloneOf(live)
	reader.reply.Target.Address.AccountId = home
	check(key, pair, workloadfence.ErrUnavailable)
	reader.reply = proto.CloneOf(live)
	reader.reply.Target.Revision = proto.Int64(2)
	check(key, pair, workloadfence.ErrStale)
	reader.reply = proto.CloneOf(live)
	reader.reply.Current.Spec.Components = append(reader.reply.Current.Spec.Components, &ioriv1.ComponentSpec{ComponentId: "extra", Kind: "worker"})
	check(key, pair, workloadfence.ErrDenied)
}

func TestAuthorityAllowsRetirementOnlyForTheAbsentInstalledComponent(t *testing.T) {
	const controller = "sa-controller"
	key := workloadfence.Key{InstallationID: "fixture", OwnerID: "owner", TargetID: "slot-owner",
		Address: store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	object := workloadfence.Object{Namespace: key.Address.AccountID, NamespaceUID: "ns-uid", ClusterID: "cluster", Name: "slot", UID: "uid"}
	_, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: key.TargetID}})
	if !ok {
		t.Fatal("invalid inventory fixture")
	}
	pair := workloadfence.Pair{Generation: 4, Revision: 2, TargetsDigest: digest}
	makeSnapshot := func(ids ...string) *ioriv1.SpecSnapshot {
		declared := &ioriv1.ApplicationSpec{SchemaVersion: "1"}
		for _, id := range ids {
			declared.Components = append(declared.Components, &ioriv1.ComponentSpec{
				ComponentId: id, Kind: "worker", Image: "registry.example/team/app@sha256:" + strings.Repeat("1", 64),
			})
		}
		normalized, err := spec.NormalizeV1(declared, spec.Version3)
		if err != nil {
			t.Fatal(err)
		}
		snapshot := &ioriv1.SpecSnapshot{
			Revision: pair.Revision, SpecDigest: normalized.Digest, Spec: normalized.Spec, NormalizationVersion: spec.Version3,
		}
		for _, component := range normalized.Spec.Components {
			id := component.GetComponentId()
			snapshot.ComponentFingerprints = append(snapshot.ComponentFingerprints, &ioriv1.ComponentFingerprint{
				ComponentId: id, Fingerprint: normalized.ComponentFingerprints[id],
			})
		}
		return snapshot
	}
	exact := &ioriv1.ControllerTarget{
		ProtectedTargetsDigest: digest, PlanState: "usable",
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: key.TargetID}},
		Target: &ioriv1.ControllerTargetSummary{Generation: pair.Generation, Mode: "active", Revision: proto.Int64(pair.Revision),
			Address: &ioriv1.EnvironmentAddress{AccountId: key.Address.AccountID, ProjectId: key.Address.ProjectID,
				ApplicationId: key.Address.ApplicationID, EnvironmentId: key.Address.EnvironmentID}},
		Current: makeSnapshot("retained", "sibling"),
	}
	present := makeSnapshot("retained", "sibling", "slot-component")
	source := &targetFixture{Controller: controller, Account: key.Address.AccountID}
	planCalls := 0
	authority, err := NewAuthority(AuthorityConfig{
		Key: key, Object: object, ControllerID: controller, ComponentID: "slot-component", Targets: source,
		Plans: fakePlanReader(func(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
			planCalls++
			return nil, workloadfence.ErrUnavailable
		}),
		Renderer: fakeRenderer(func(context.Context, workloadfence.Key, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error) {
			t.Fatal("an absent component reached rendering")
			return workloadfence.WorkloadChange{}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	request := workloadfence.WorkRequest{ID: "retire", ControllerIdentity: controller, ComponentID: "slot-component", Pair: pair, Retire: true}
	t.Run("only an exact open episode authorizes readback", func(t *testing.T) {
		episode := store.WorkloadRetirement{ComponentID: request.ComponentID, ComponentKind: "web", RemovedAtRevision: pair.Revision}
		for _, tc := range []struct {
			name string
			edit func(*ioriv1.ControllerTarget)
			want error
		}{
			{"open old web", func(*ioriv1.ControllerTarget) {}, nil},
			{"episode absent", func(r *ioriv1.ControllerTarget) { r.WorkloadRetirements = nil }, workloadfence.ErrDenied},
			{"different old kind", func(r *ioriv1.ControllerTarget) {
				r.WorkloadRetirements[0].ComponentKind = "worker"
			}, workloadfence.ErrDenied},
			{"ID still present as a worker", func(r *ioriv1.ControllerTarget) { r.Current = present }, workloadfence.ErrDenied},
			{"future removal", func(r *ioriv1.ControllerTarget) {
				r.WorkloadRetirements[0].RemovedAtRevision++
			}, workloadfence.ErrUnavailable},
			{"invalid truncated list", func(r *ioriv1.ControllerTarget) { r.MoreWorkloadRetirements = true }, workloadfence.ErrUnavailable},
		} {
			t.Run(tc.name, func(t *testing.T) {
				source.reply = proto.CloneOf(exact)
				source.reply.WorkloadRetirements = []*ioriv1.WorkloadRetirement{{ComponentId: episode.ComponentID,
					ComponentKind: episode.ComponentKind, RemovedAtRevision: episode.RemovedAtRevision}}
				tc.edit(source.reply)
				if err := authority.AuthorizeRetirement(t.Context(), key, pair, controller, episode); !errors.Is(err, tc.want) || planCalls != 0 {
					t.Fatalf("retirement authorization returned %v, want %v; plan calls %d", err, tc.want, planCalls)
				}
			})
		}
	})
	for _, tc := range []struct {
		name string
		edit func(*ioriv1.ControllerTarget)
		want error
	}{
		{"complete active declaration excludes the installed component", func(*ioriv1.ControllerTarget) {}, nil},
		{"component still present", func(r *ioriv1.ControllerTarget) { r.Current = present }, workloadfence.ErrDenied},
		{"revision superseded", func(r *ioriv1.ControllerTarget) {
			r.Target.Revision = proto.Int64(pair.Revision + 1)
			r.Current.Revision++
		}, workloadfence.ErrStale},
		{"assignment generation superseded", func(r *ioriv1.ControllerTarget) { r.Target.Generation++ }, workloadfence.ErrStale},
		{"assignment pending", func(r *ioriv1.ControllerTarget) { r.Target.Mode = "pending_barrier" }, workloadfence.ErrDenied},
		{"placement outdated", func(r *ioriv1.ControllerTarget) { r.PlanState = "outdated" }, workloadfence.ErrStale},
		{"foreign address", func(r *ioriv1.ControllerTarget) { r.Target.Address.AccountId = "different-account" }, workloadfence.ErrUnavailable},
		{"unpinned owner", func(r *ioriv1.ControllerTarget) { r.ProtectedTargets[0].TargetId = "other-slot" }, workloadfence.ErrUnavailable},
		{"unsupported normalization version", func(r *ioriv1.ControllerTarget) { r.Current.NormalizationVersion++ }, workloadfence.ErrUnavailable},
		{"inexact digest", func(r *ioriv1.ControllerTarget) { r.Current.SpecDigest = present.SpecDigest }, workloadfence.ErrUnavailable},
		{"invalid component", func(r *ioriv1.ControllerTarget) { r.Current.Spec.Components[0].Image = "" }, workloadfence.ErrUnavailable},
		{"duplicate component", func(r *ioriv1.ControllerTarget) {
			r.Current.Spec.Components = append(r.Current.Spec.Components, r.Current.Spec.Components[0])
		}, workloadfence.ErrUnavailable},
		{"noncanonical defaults", func(r *ioriv1.ControllerTarget) { r.Current.Spec.Components[0].Replicas = nil }, workloadfence.ErrUnavailable},
		{"incomplete fingerprints", func(r *ioriv1.ControllerTarget) { r.Current.ComponentFingerprints = nil }, workloadfence.ErrUnavailable},
		{"duplicate fingerprints", func(r *ioriv1.ControllerTarget) {
			r.Current.ComponentFingerprints[1] = r.Current.ComponentFingerprints[0]
		}, workloadfence.ErrUnavailable},
		{"contradictory fingerprint", func(r *ioriv1.ControllerTarget) {
			r.Current.ComponentFingerprints[0].ComponentId = request.ComponentID
		}, workloadfence.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source.reply = proto.CloneOf(exact)
			tc.edit(source.reply)
			change, err := authority.LoadChange(t.Context(), key, request)
			if !errors.Is(err, tc.want) || change.Retire != (tc.want == nil) || change.Replicas != 0 || len(change.Template) != 0 || planCalls != 0 {
				t.Fatalf("retirement change = %+v, err = %v, plan calls = %d; want %v", change, err, planCalls, tc.want)
			}
		})
	}
	source.reply = exact
	for _, mutate := range []func(*workloadfence.WorkRequest){
		func(r *workloadfence.WorkRequest) { r.ComponentID = "unknown-component" },
		func(r *workloadfence.WorkRequest) { r.ControllerIdentity = "foreign-controller" },
		func(r *workloadfence.WorkRequest) { r.Pair.Revision = 0 },
	} {
		foreign := request
		mutate(&foreign)
		if _, err := authority.LoadChange(t.Context(), key, foreign); !errors.Is(err, workloadfence.ErrDenied) {
			t.Fatalf("authority accepted mismatched retirement %+v: %v", foreign, err)
		}
	}
	source.err = status.Error(codes.NotFound, "controller assignment superseded")
	if _, err := authority.LoadChange(t.Context(), key, request); !errors.Is(err, workloadfence.ErrDenied) {
		t.Fatalf("authority accepted retirement after losing access: %v", err)
	}
	source.err = nil
	request.Retire = false
	change, err := authority.LoadChange(t.Context(), key, request)
	if !errors.Is(err, workloadfence.ErrUnavailable) || change.Retire || planCalls != 1 {
		t.Fatalf("apply with missing profile = %+v, %v, plan calls = %d", change, err, planCalls)
	}
}

func TestAuthorityDeactivatesOnlyTheLiveManagedWebSlot(t *testing.T) {
	_, source, route, fence, _ := routeAuthorityFixture(t)
	key := workloadfence.Key{InstallationID: route.InstallationID, OwnerID: "owner", TargetID: "slot", Address: route.Address}
	object := workloadfence.Object{Namespace: key.Address.AccountID, NamespaceUID: "ns-uid", ClusterID: "cluster", Name: "slot", UID: "uid"}
	workloadTarget := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	routeTarget := store.FenceTarget{Kind: "routes", TargetID: route.TargetID}
	bindInventory := func(target *ioriv1.ControllerTarget, items []store.FenceTarget) workloadfence.Pair {
		t.Helper()
		inventory, digest, ok := store.CanonicalFenceTargets(items)
		if !ok {
			t.Fatal("invalid inventory fixture")
		}
		target.ProtectedTargets = nil
		for _, item := range inventory {
			target.ProtectedTargets = append(target.ProtectedTargets, &ioriv1.FenceTarget{Kind: item.Kind, TargetId: item.TargetID})
		}
		target.ProtectedTargetsDigest = digest
		return workloadfence.Pair{Generation: fence.Generation, Revision: fence.Revision, TargetsDigest: digest}
	}
	bindSnapshot := func(snapshot *ioriv1.SpecSnapshot) *ioriv1.SpecSnapshot {
		t.Helper()
		normalized, err := spec.NormalizeV1(snapshot.GetSpec(), snapshot.GetNormalizationVersion())
		if err != nil {
			t.Fatal(err)
		}
		snapshot.ComponentFingerprints = []*ioriv1.ComponentFingerprint{{ComponentId: "web", Fingerprint: normalized.ComponentFingerprints["web"]}}
		return snapshot
	}
	exact := source.reply
	exact.Current = bindSnapshot(exact.Current)
	pair := bindInventory(exact, []store.FenceTarget{workloadTarget, routeTarget})
	config := AuthorityConfig{Key: key, Object: object, ComponentID: "web", ControllerID: fence.ControllerID, Targets: source,
		ManagedRoute: &route, Plans: fakePlanReader(func(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
			t.Error("deactivation tried to read an artifact plan")
			return nil, workloadfence.ErrUnavailable
		}), Renderer: fakeRenderer(func(context.Context, workloadfence.Key, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error) {
			t.Error("deactivation tried to generate a template")
			return workloadfence.WorkloadChange{}, workloadfence.ErrUnavailable
		})}
	authority, err := NewAuthority(config)
	if err != nil {
		t.Fatal(err)
	}
	request := workloadfence.WorkRequest{ControllerIdentity: fence.ControllerID, ComponentID: config.ComponentID, Pair: pair, Deactivate: true}
	if change, err := authority.LoadChange(t.Context(), key, request); err != nil || !change.Deactivate || change.Retire || change.Replicas != 0 || len(change.Template) != 0 {
		t.Fatalf("live routed web plan = %+v, %v", change, err)
	}
	t.Run("unrouted authority", func(t *testing.T) {
		config.ManagedRoute = nil
		unrouted, err := NewAuthority(config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unrouted.LoadChange(t.Context(), key, request); !errors.Is(err, workloadfence.ErrDenied) {
			t.Fatalf("unrouted deactivation = %v", err)
		}
	})
	t.Run("route missing from protected inventory", func(t *testing.T) {
		source.reply = proto.CloneOf(exact)
		outsideRoute := request
		outsideRoute.Pair = bindInventory(source.reply, []store.FenceTarget{workloadTarget})
		if _, err := authority.LoadChange(t.Context(), key, outsideRoute); !errors.Is(err, workloadfence.ErrDenied) {
			t.Fatalf("deactivation outside protected routes = %v", err)
		}
	})
	t.Run("different live route version", func(t *testing.T) {
		source.reply = proto.CloneOf(exact)
		source.reply.Current = bindSnapshot(routeAuthoritySnapshot(t, fence.Revision, &ioriv1.ExternalRef{Id: route.RouteID, Version: "other"}))
		if _, err := authority.LoadChange(t.Context(), key, request); !errors.Is(err, workloadfence.ErrDenied) {
			t.Fatalf("deactivation with another declared route = %v", err)
		}
	})
	t.Run("inexact declaration fingerprint", func(t *testing.T) {
		source.reply = proto.CloneOf(exact)
		source.reply.Current.ComponentFingerprints[0].Fingerprint = "foreign"
		if _, err := authority.LoadChange(t.Context(), key, request); !errors.Is(err, workloadfence.ErrUnavailable) {
			t.Fatalf("deactivation with a different fingerprint = %v", err)
		}
	})
}

type targetFixture struct {
	Controller, Account string
	reply               *ioriv1.ControllerTarget
	err                 error
}

func (f *targetFixture) BoundController() (string, string) { return f.Controller, f.Account }
func (f *targetFixture) GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error) {
	return f.reply, f.err
}

type fakePlanReader func(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error)

func (f fakePlanReader) ReadWorkloadPlan(ctx context.Context, query effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
	return f(ctx, query)
}

type fakeRenderer func(context.Context, workloadfence.Key, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error)

func (f fakeRenderer) Render(ctx context.Context, key workloadfence.Key, target *ioriv1.ControllerTarget,
	plan *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error) {
	return f(ctx, key, target, plan)
}
