// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestRouteAuthorityFenceStates(t *testing.T) {
	authority, source, scope, fence, inventory := routeAuthorityFixture(t)
	for _, tc := range []struct {
		name, mode, plan string
		preparing        bool
		err              error
	}{
		{name: "active open or report", mode: "active", plan: "usable"},
		{name: "active prepare", mode: "active", plan: "usable", preparing: true},
		{name: "pending prepare", mode: "pending_barrier", plan: "usable", preparing: true},
		{name: "pending open or report", mode: "pending_barrier", plan: "usable", err: routeledger.ErrStale},
		{name: "active outdated prepare", mode: "active", plan: "outdated", preparing: true},
		{name: "pending outdated prepare", mode: "pending_barrier", plan: "outdated", preparing: true},
		{name: "outdated open or report", mode: "active", plan: "outdated", err: routeledger.ErrStale},
		{name: "unknown plan", mode: "active", preparing: true, err: routeledger.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source.reply.Target.Mode, source.reply.PlanState = tc.mode, tc.plan
			got, err := authority.AuthorizeRouteFence(t.Context(), scope, fence, tc.preparing)
			if !errors.Is(err, tc.err) || (tc.err != nil && got != nil) || (tc.err == nil && !slices.Equal(got, inventory)) {
				t.Fatalf("AuthorizeRouteFence inventory = %v, error = %v, want error %v", got, err, tc.err)
			}
		})
	}

	source.reply.Target.Mode, source.reply.PlanState = "pending_barrier", "outdated"
	source.reply.Current = routeAuthoritySnapshot(t, fence.Revision, nil)
	got, err := authority.AuthorizeRouteFence(t.Context(), scope, fence, true)
	if err != nil || !slices.Equal(got, inventory) {
		t.Fatalf("prepare a pinned route absent from the current spec = %v, %v", got, err)
	}
}

func TestRouteAuthorityFenceBootstrap(t *testing.T) {
	authority, source, scope, fence, inventory := routeAuthorityFixture(t)
	current := source.reply.Current
	fence.Revision = 0
	source.reply.Target.Revision, source.reply.Current = nil, nil
	got, err := authority.AuthorizeRouteFence(t.Context(), scope, fence, false)
	if err != nil || !slices.Equal(got, inventory) {
		t.Fatalf("bootstrap active = %v, %v", got, err)
	}
	source.reply.Target.Mode = "pending_barrier"
	got, err = authority.AuthorizeRouteFence(t.Context(), scope, fence, true)
	if err != nil || !slices.Equal(got, inventory) {
		t.Fatalf("bootstrap prepare = %v, %v", got, err)
	}
	source.reply.Target.Revision = proto.Int64(0)
	if _, err := authority.AuthorizeRouteFence(t.Context(), scope, fence, true); !errors.Is(err, routeledger.ErrUnavailable) {
		t.Fatalf("bootstrap with explicit revision = %v", err)
	}
	source.reply.Target.Revision, source.reply.Current = nil, current
	if _, err := authority.AuthorizeRouteFence(t.Context(), scope, fence, true); !errors.Is(err, routeledger.ErrUnavailable) {
		t.Fatalf("bootstrap with current snapshot = %v", err)
	}
}

func TestRouteAuthorityFenceRejectsMismatchedScopeAndController(t *testing.T) {
	authority, source, scope, fence, _ := routeAuthorityFixture(t)
	for _, tc := range []struct {
		name   string
		change func(*routeledger.Scope, *routeledger.Fence)
	}{
		{"installation", func(s *routeledger.Scope, _ *routeledger.Fence) { s.InstallationID += "-other" }},
		{"target", func(s *routeledger.Scope, _ *routeledger.Fence) { s.TargetID += "-other" }},
		{"route", func(s *routeledger.Scope, _ *routeledger.Fence) { s.RouteID += "-other" }},
		{"route version", func(s *routeledger.Scope, _ *routeledger.Fence) { s.RouteVersion += "-other" }},
		{"address", func(s *routeledger.Scope, _ *routeledger.Fence) { s.Address.ProjectID += "-other" }},
		{"controller", func(_ *routeledger.Scope, f *routeledger.Fence) { f.ControllerID = "previous-controller" }},
		{"generation", func(_ *routeledger.Scope, f *routeledger.Fence) { f.Generation-- }},
		{"revision", func(_ *routeledger.Scope, f *routeledger.Fence) { f.Revision-- }},
		{"digest", func(_ *routeledger.Scope, f *routeledger.Fence) {
			f.TargetsDigest = "sha256:" + strings.Repeat("f", 64)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotScope, gotFence := scope, fence
			tc.change(&gotScope, &gotFence)
			if got, err := authority.AuthorizeRouteFence(t.Context(), gotScope, gotFence, true); !errors.Is(err, routeledger.ErrStale) || got != nil {
				t.Fatalf("mismatched fence = %v, %v", got, err)
			}
		})
	}
	for _, code := range []codes.Code{codes.NotFound, codes.PermissionDenied, codes.Unauthenticated} {
		source.err = status.Error(code, "controller unavailable")
		if got, err := authority.AuthorizeRouteFence(t.Context(), scope, fence, true); !errors.Is(err, routeledger.ErrStale) || got != nil {
			t.Fatalf("revoked controller (%v) = %v, %v", code, got, err)
		}
	}
	source.err = status.Error(codes.Unavailable, "dependency unavailable")
	source.Account = "other-account"
	if got, err := authority.AuthorizeRouteFence(t.Context(), scope, fence, true); !errors.Is(err, routeledger.ErrStale) || got != nil {
		t.Fatalf("changed bound account = %v, %v", got, err)
	}
	source.Account, source.Controller = scope.Address.AccountID, "previous-controller"
	if got, err := authority.AuthorizeRouteFence(t.Context(), scope, fence, true); !errors.Is(err, routeledger.ErrStale) || got != nil {
		t.Fatalf("changed bound controller = %v, %v", got, err)
	}
}

func TestRouteAuthorityFenceRejectsMalformedTargets(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*ioriv1.ControllerTarget, *routeledger.Fence)
	}{
		{"foreign address", func(target *ioriv1.ControllerTarget, _ *routeledger.Fence) {
			target.Target.Address.ApplicationId = "iap-00000000000000002"
		}},
		{"wrong current revision", func(target *ioriv1.ControllerTarget, _ *routeledger.Fence) { target.Current.Revision-- }},
		{"missing current snapshot", func(target *ioriv1.ControllerTarget, _ *routeledger.Fence) { target.Current = nil }},
		{"noncanonical spec", func(target *ioriv1.ControllerTarget, _ *routeledger.Fence) {
			target.Current.Spec.Components[0].Replicas = nil
		}},
		{"wrong spec digest", func(target *ioriv1.ControllerTarget, _ *routeledger.Fence) { target.Current.SpecDigest = "wrong" }},
		{"noncanonical inventory", func(target *ioriv1.ControllerTarget, _ *routeledger.Fence) {
			slices.Reverse(target.ProtectedTargets)
		}},
		{"duplicate inventory item", func(target *ioriv1.ControllerTarget, _ *routeledger.Fence) {
			target.ProtectedTargets = append(target.ProtectedTargets, target.ProtectedTargets[0])
		}},
		{"inventory digest mismatch", func(target *ioriv1.ControllerTarget, _ *routeledger.Fence) {
			target.ProtectedTargets[0].TargetId += "-other"
		}},
		{"missing pinned route", func(target *ioriv1.ControllerTarget, fence *routeledger.Fence) {
			target.ProtectedTargets = target.ProtectedTargets[:1]
			item := target.ProtectedTargets[0]
			_, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: item.Kind, TargetID: item.TargetId}})
			target.ProtectedTargetsDigest, fence.TargetsDigest = digest, digest
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority, source, scope, fence, _ := routeAuthorityFixture(t)
			tc.change(source.reply, &fence)
			if got, err := authority.AuthorizeRouteFence(t.Context(), scope, fence, true); !errors.Is(err, routeledger.ErrUnavailable) || got != nil {
				t.Fatalf("malformed target = %v, %v", got, err)
			}
		})
	}
}

func TestRouteAuthorityDeclarationUsesExactCurrentReferenceAndRetirement(t *testing.T) {
	authority, source, scope, fence, _ := routeAuthorityFixture(t)
	command := routeledger.DeclarationIntent{Scope: scope, Fence: fence, Action: routeledger.DeclareRoute}
	if err := authority.AuthorizeRoute(t.Context(), command); err != nil {
		t.Fatalf("declare current route: %v", err)
	}
	other := &ioriv1.ExternalRef{Id: scope.RouteID, Version: "other-version"}
	source.reply.Current = routeAuthoritySnapshot(t, fence.Revision, other)
	if err := authority.AuthorizeRoute(t.Context(), command); !errors.Is(err, routeledger.ErrStale) {
		t.Fatalf("declare different version: %v", err)
	}
	source.reply.RouteRetirements = []*ioriv1.RouteRetirement{{
		Ref: &ioriv1.ExternalRef{Id: scope.RouteID, Version: scope.RouteVersion}, RemovedAtRevision: 2,
	}}
	command.Action, command.RemovedAtRevision = routeledger.RetireRoute, 2
	if err := authority.AuthorizeRoute(t.Context(), command); err != nil {
		t.Fatalf("retire exact episode: %v", err)
	}
	command.RemovedAtRevision = 3
	if err := authority.AuthorizeRoute(t.Context(), command); !errors.Is(err, routeledger.ErrStale) {
		t.Fatalf("retire different episode: %v", err)
	}
	command.Action, command.RemovedAtRevision = routeledger.RestoreRoute, 2
	if err := authority.AuthorizeRoute(t.Context(), command); !errors.Is(err, routeledger.ErrStale) {
		t.Fatalf("restore missing route: %v", err)
	}
	source.reply.Current = routeAuthoritySnapshot(t, fence.Revision, source.reply.RouteRetirements[0].Ref)
	if err := authority.AuthorizeRoute(t.Context(), command); !errors.Is(err, routeledger.ErrUnavailable) {
		t.Fatalf("restore route with inconsistent open episode: %v", err)
	}
	source.reply.RouteRetirements = nil
	if err := authority.AuthorizeRoute(t.Context(), command); err != nil {
		t.Fatalf("restore exact route: %v", err)
	}
	source.reply.PlanState = "outdated"
	if err := authority.AuthorizeRoute(t.Context(), command); !errors.Is(err, routeledger.ErrStale) {
		t.Fatalf("restore with outdated plan: %v", err)
	}
}

func TestRouteAuthorityVerifiedPoolWriteRequiresCurrentDeclaration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *targetFixture, *routeledger.DeclarationIntent)
		want   error
		reads  int
	}{
		{name: "publish current route", reads: 1},
		{name: "restore current route", reads: 1, change: func(_ *testing.T, _ *targetFixture, intent *routeledger.DeclarationIntent) {
			intent.Action, intent.RemovedAtRevision = routeledger.RestoreRoute, 2
		}},
		{name: "pending assignment", want: routeledger.ErrStale, reads: 1, change: func(_ *testing.T, source *targetFixture, _ *routeledger.DeclarationIntent) {
			source.reply.Target.Mode = "pending_barrier"
		}},
		{name: "new revision", want: routeledger.ErrStale, reads: 1, change: func(_ *testing.T, source *targetFixture, _ *routeledger.DeclarationIntent) {
			source.reply.Target.Revision = proto.Int64(source.reply.Target.GetRevision() + 1)
		}},
		{name: "noncanonical inventory", want: routeledger.ErrUnavailable, reads: 1, change: func(_ *testing.T, source *targetFixture, _ *routeledger.DeclarationIntent) {
			slices.Reverse(source.reply.ProtectedTargets)
		}},
		{name: "foreign controller", want: routeledger.ErrStale, change: func(_ *testing.T, _ *targetFixture, intent *routeledger.DeclarationIntent) {
			intent.Fence.ControllerID = "foreign-controller"
		}},
		{name: "revoked target read", want: routeledger.ErrStale, reads: 1, change: func(_ *testing.T, source *targetFixture, _ *routeledger.DeclarationIntent) {
			source.err = status.Error(codes.PermissionDenied, "revoked")
		}},
		{name: "restore still withdrawn route", want: routeledger.ErrStale, reads: 1, change: func(t *testing.T, source *targetFixture, intent *routeledger.DeclarationIntent) {
			intent.Action, intent.RemovedAtRevision = routeledger.RestoreRoute, 2
			source.reply.Current = routeAuthoritySnapshot(t, intent.Fence.Revision, &ioriv1.ExternalRef{Id: intent.Scope.RouteID, Version: "v2"})
			source.reply.RouteRetirements = []*ioriv1.RouteRetirement{{Ref: &ioriv1.ExternalRef{Id: intent.Scope.RouteID, Version: intent.Scope.RouteVersion}, RemovedAtRevision: 2}}
		}},
		{name: "withdraw command", want: routeledger.ErrInvalid, change: func(_ *testing.T, _ *targetFixture, intent *routeledger.DeclarationIntent) {
			intent.Action, intent.RemovedAtRevision = routeledger.RetireRoute, 2
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority, source, scope, fence, inventory := routeAuthorityFixture(t)
			reader := &countedRouteTargetReader{TargetReader: source}
			authority.targets = reader
			intent := routeledger.DeclarationIntent{Scope: scope, Fence: fence, Action: routeledger.DeclareRoute}
			if tc.change != nil {
				tc.change(t, source, &intent)
			}
			got, err := authority.AuthorizeVerifiedPoolWrite(t.Context(), intent, fence.TargetsDigest)
			if !errors.Is(err, tc.want) || reader.reads != tc.reads ||
				(tc.want == nil && !slices.Equal(got, inventory)) || (tc.want != nil && got != nil) {
				t.Fatalf("locked authorization returned %v, %v after %d reads, want %v and %d reads", got, err, reader.reads, tc.want, tc.reads)
			}
		})
	}
}

type countedRouteTargetReader struct {
	TargetReader
	reads int
}

func (r *countedRouteTargetReader) GetTarget(ctx context.Context, environmentID string) (*ioriv1.ControllerTarget, error) {
	r.reads++
	return r.TargetReader.GetTarget(ctx, environmentID)
}

func routeAuthorityFixture(t *testing.T) (*RouteAuthority, *targetFixture, routeledger.Scope, routeledger.Fence, []store.FenceTarget) {
	t.Helper()
	scope := routeledger.Scope{
		InstallationID: "installation", TargetID: "route-owner", RouteID: "public", RouteVersion: "v1",
		Address: store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"},
	}
	inventory, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{
		{Kind: "routes", TargetID: scope.TargetID}, {Kind: "jobs", TargetID: "job-owner"},
	})
	if !ok {
		t.Fatal("invalid fixture inventory")
	}
	fence := routeledger.Fence{Generation: 2, Revision: 3, TargetsDigest: digest, ControllerID: "controller"}
	address := scope.Address
	target := &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{
			Address: &ioriv1.EnvironmentAddress{
				AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
			},
			Generation: fence.Generation, Mode: "active", Revision: proto.Int64(fence.Revision),
		},
		PlanState: "usable", ProtectedTargetsDigest: digest,
		Current: routeAuthoritySnapshot(t, fence.Revision, &ioriv1.ExternalRef{Id: scope.RouteID, Version: scope.RouteVersion}),
	}
	for _, item := range inventory {
		target.ProtectedTargets = append(target.ProtectedTargets, &ioriv1.FenceTarget{Kind: item.Kind, TargetId: item.TargetID})
	}
	source := &targetFixture{Controller: fence.ControllerID, Account: address.AccountID, reply: target}
	authority, err := NewRouteAuthority(scope, source, nil)
	if err != nil {
		t.Fatal(err)
	}
	return authority, source, scope, fence, inventory
}

func routeAuthoritySnapshot(t *testing.T, revision int64, ref *ioriv1.ExternalRef) *ioriv1.SpecSnapshot {
	t.Helper()
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: "web", Kind: "web", Image: "registry.example/proj/web@sha256:" + strings.Repeat("a", 64),
		ContainerPort: proto.Int32(8080), ReadinessProbe: &ioriv1.Probe{Path: "/ready", Port: 8080}, Route: ref,
	}}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	return &ioriv1.SpecSnapshot{
		Revision: revision, SpecDigest: normalized.Digest, NormalizationVersion: spec.Version3, Spec: normalized.Spec,
	}
}
