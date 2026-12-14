// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertarget

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestRoutePoolAuthorityReadsExactCurrentWorkload(t *testing.T) {
	f := newRoutePoolFixture(t)
	targets := &countedRouteTargetReader{TargetReader: f.source}
	f.authority.route.targets = targets
	got, err := f.authority.AuthorizeRoutePool(t.Context(), f.query)
	row := f.result.Items[0]
	if err != nil || got == nil || got.TargetID != row.Target.TargetID || got.ComponentID != "web" ||
		got.SnapshotID != row.SnapshotID || got.WorkloadUID != row.Instances[0].WorkloadUID || got.SlotEpoch != row.SlotEpoch ||
		!got.ValidFrom.Equal(row.ValidFrom) || !got.ObservedAt.Equal(f.query.Selection.ObservedAt) ||
		got.DeclaredReplicas != 2 || len(got.Instances) != len(row.Instances) {
		t.Fatalf("AuthorizeRoutePool evidence = %+v, error = %v", got, err)
	}
	for i, want := range row.Instances {
		got := got.Instances[i]
		if got.Backend != want.Backend || got.Generation != want.Generation || got.Revision != want.Revision ||
			got.ImageDigest != want.ImageDigest || got.RuntimeImageDigest != want.RuntimeImageDigest ||
			got.AppliedFingerprint != want.AppliedFingerprint {
			t.Fatalf("AuthorizeRoutePool instance = %+v, want %+v", got, want)
		}
	}
	request := f.request
	if targets.reads != 2 || f.reads != 1 || request.Historical || request.Scope != f.result.Scope ||
		!slices.Equal(request.ProtectedTargets, f.inventory) || len(request.Items) != 1 {
		t.Fatalf("target reads = %d, evidence reads = %d, request = %+v", targets.reads, f.reads, request)
	}
	item := request.Items[0]
	if item.Kind != statusevidence.KindInstances || item.ID != f.result.Items[0].ID || item.ComponentID != "web" ||
		!item.ObservedAt.Equal(f.query.Selection.ObservedAt) || !slices.Equal(item.InstanceIDs, []string{"pod-a", "pod-b"}) {
		t.Fatalf("evidence selector = %+v", item)
	}
}

func TestRoutePoolAuthorityRequiresSlotEvidenceForPartialReadySelection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*statusevidence.ReadEvidence)
		want   error
	}{
		{name: "exact ready slot"},
		{name: "missing slot epoch", change: func(row *statusevidence.ReadEvidence) { row.SlotEpoch = 0 }, want: routeledger.ErrUnavailable},
		{name: "missing deployment UID", change: func(row *statusevidence.ReadEvidence) { row.Instances[0].WorkloadUID = "" }, want: routeledger.ErrUnavailable},
		{name: "not ready", change: func(row *statusevidence.ReadEvidence) { row.Instances[0].Ready = false }, want: routeledger.ErrStale},
		{name: "different Pod", change: func(row *statusevidence.ReadEvidence) {
			row.Instances[0].InstanceID, row.Instances[0].Backend.PodUID = "pod-c", "pod-c"
		}, want: routeledger.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoutePoolFixture(t)
			f.query.Selection.InstanceIDs = f.query.Selection.InstanceIDs[:1]
			row := &f.result.Items[0]
			row.Instances = row.Instances[:1]
			if tc.change != nil {
				tc.change(row)
			}
			f.query.AllowPartial = true
			got, err := f.authority.AuthorizeRoutePool(t.Context(), f.query)
			if !errors.Is(err, tc.want) || f.reads != 1 || !slices.Equal(f.request.Items[0].InstanceIDs, []string{"pod-b"}) {
				t.Fatalf("partial selection evidence = %+v, error = %v, request = %+v", got, err, f.request)
			}
			if tc.want == nil && (got == nil || got.DeclaredReplicas != 2 || got.WorkloadUID != row.Instances[0].WorkloadUID ||
				got.SlotEpoch != row.SlotEpoch || len(got.Instances) != 1 || got.Instances[0].Backend.PodUID != "pod-b") {
				t.Fatalf("partial selection lost the declared replica count or verified Ready evidence: %+v", got)
			}
			if tc.want != nil && got != nil {
				t.Fatalf("rejected partial selection returned evidence: %+v", got)
			}
		})
	}
}

func TestRoutePoolAuthorityAllowsLegacyEvidence(t *testing.T) {
	f := newRoutePoolFixture(t)
	row := &f.result.Items[0]
	row.SlotEpoch = 0
	for i := range row.Instances {
		row.Instances[i].WorkloadUID = ""
	}
	got, err := f.authority.AuthorizeRoutePool(t.Context(), f.query)
	if err != nil || got == nil || got.WorkloadUID != "" || got.SlotEpoch != 0 {
		t.Fatalf("AuthorizeRoutePool with legacy evidence = %+v, error = %v", got, err)
	}
	row.Instances[0].WorkloadUID = "workload-a"
	row.Instances[1].WorkloadUID = "workload-b"
	got, err = f.authority.AuthorizeRoutePool(t.Context(), f.query)
	if err != nil || got == nil || got.WorkloadUID != "" || got.SlotEpoch != 0 {
		t.Fatalf("AuthorizeRoutePool with legacy mixed provenance = %+v, error = %v", got, err)
	}
}

func TestRoutePoolAuthorityAllowsOwnerClockSkew(t *testing.T) {
	f := newRoutePoolFixture(t)
	row := &f.result.Items[0]
	row.MeasuredAt = row.MeasuredAt.Add(time.Second)
	row.ReadAt = row.MeasuredAt
	if got, err := f.authority.AuthorizeRoutePool(t.Context(), f.query); err != nil || len(got.Instances) != 2 {
		t.Fatalf("AuthorizeRoutePool with owner clock skew = %v, %v", got, err)
	}
}

func TestRoutePoolAuthorityRejectsDifferentDeclaredRouteVersion(t *testing.T) {
	f := newRoutePoolFixture(t)
	current := f.source.reply.Current
	current.Spec.Components[1].Route.Version = "v2"
	normalizePoolFixtureSnapshot(t, current)
	if got, err := f.authority.AuthorizeRoutePool(t.Context(), f.query); !errors.Is(err, routeledger.ErrStale) || got != nil || f.reads != 0 {
		t.Fatalf("AuthorizeRoutePool backends = %v, error = %v, reads = %d, want stale without evidence read", got, err, f.reads)
	}
}

func TestRoutePoolAuthorityRejectsInexactTargetOrSelection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*routePoolFixture)
		want   error
	}{
		{"pending generation", func(f *routePoolFixture) { f.source.reply.Target.Mode = "pending_barrier" }, routeledger.ErrStale},
		{"outdated plan", func(f *routePoolFixture) { f.source.reply.PlanState = "outdated" }, routeledger.ErrStale},
		{"foreign route scope", func(f *routePoolFixture) { f.query.Scope.RouteVersion = "v2" }, routeledger.ErrStale},
		{"wrong address", func(f *routePoolFixture) { f.source.reply.Target.Address.ProjectId = "other" }, routeledger.ErrUnavailable},
		{"wrong fingerprint", func(f *routePoolFixture) {
			fingerprints := f.source.reply.Current.ComponentFingerprints
			fingerprints[1].Fingerprint = fingerprints[0].Fingerprint
		}, routeledger.ErrUnavailable},
		{"missing fingerprints", func(f *routePoolFixture) { f.source.reply.Current.ComponentFingerprints = nil }, routeledger.ErrUnavailable},
		{"missing pinned workload", func(f *routePoolFixture) { f.authority.workload.TargetID = "missing" }, routeledger.ErrUnavailable},
		{"stale observation", func(f *routePoolFixture) { f.query.Selection.ObservedAt = time.Now().Add(-time.Minute) }, routeledger.ErrStale},
		{"future observation", func(f *routePoolFixture) { f.query.Selection.ObservedAt = time.Now().Add(time.Minute) }, routeledger.ErrStale},
		{"short selected pool", func(f *routePoolFixture) { f.query.Selection.InstanceIDs = []string{"pod-a"} }, routeledger.ErrInvalid},
		{"extra selected replica", func(f *routePoolFixture) {
			f.query.Selection.InstanceIDs = append(f.query.Selection.InstanceIDs, "pod-c")
		}, routeledger.ErrInvalid},
		{"duplicate selected replica", func(f *routePoolFixture) { f.query.Selection.InstanceIDs = []string{"pod-a", "pod-a"} }, routeledger.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoutePoolFixture(t)
			tc.change(f)
			if got, err := f.authority.AuthorizeRoutePool(t.Context(), f.query); !errors.Is(err, tc.want) || got != nil || f.reads != 0 {
				t.Fatalf("AuthorizeRoutePool backends = %v, error = %v, reads = %d, want %v without evidence read", got, err, f.reads, tc.want)
			}
		})
	}
}

func TestRoutePoolAuthorityRejectsInexactWorkloadEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*statusevidence.ReadEvidence, time.Time)
		want   error
	}{
		{"wrong workload target in inventory", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Target.TargetID = "other-workload" }, routeledger.ErrUnavailable},
		{"wrong target kind", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Target.Kind = "routes" }, routeledger.ErrUnavailable},
		{"wrong evidence ID", func(row *statusevidence.ReadEvidence, _ time.Time) { row.ID = "other" }, routeledger.ErrUnavailable},
		{"wrong evidence kind", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Kind = statusevidence.KindRoute }, routeledger.ErrUnavailable},
		{"unconfirmed", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Result = statusevidence.MissingOrMismatch }, routeledger.ErrStale},
		{"unavailable", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Result = statusevidence.Unavailable }, routeledger.ErrUnavailable},
		{"negative slot epoch", func(row *statusevidence.ReadEvidence, _ time.Time) { row.SlotEpoch = -1 }, routeledger.ErrUnavailable},
		{"missing interval", func(row *statusevidence.ReadEvidence, _ time.Time) {
			row.ValidFrom, row.ValidThrough = time.Time{}, time.Time{}
		}, routeledger.ErrUnavailable},
		{"observation precedes interval", func(row *statusevidence.ReadEvidence, at time.Time) { row.ValidFrom = at.Add(time.Nanosecond) }, routeledger.ErrUnavailable},
		{"interval already ended", func(row *statusevidence.ReadEvidence, at time.Time) { row.ValidThrough = at.Add(-time.Nanosecond) }, routeledger.ErrUnavailable},
		{"measurement predates claimed coverage", func(row *statusevidence.ReadEvidence, at time.Time) { row.MeasuredAt = at.Add(-time.Nanosecond) }, routeledger.ErrUnavailable},
		{"read predates measurement", func(row *statusevidence.ReadEvidence, at time.Time) { row.ReadAt = at.Add(-time.Nanosecond) }, routeledger.ErrUnavailable},
		{"read is in future", func(row *statusevidence.ReadEvidence, at time.Time) { row.ReadAt = at.Add(time.Minute) }, routeledger.ErrUnavailable},
		{"unselected instance", func(row *statusevidence.ReadEvidence, _ time.Time) {
			row.Instances[0].InstanceID, row.Instances[0].Backend.PodUID = "pod-c", "pod-c"
		}, routeledger.ErrUnavailable},
		{"duplicate instance", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Instances[0] = row.Instances[1] }, routeledger.ErrUnavailable},
		{"instance differs from Pod UID", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Instances[0].Backend.PodUID = "foreign-pod" }, routeledger.ErrUnavailable},
		{"invalid cluster shape", func(row *statusevidence.ReadEvidence, _ time.Time) {
			row.Instances[0].Backend.ClusterID = "foreign/cluster"
		}, routeledger.ErrUnavailable},
		{"inconsistent namespace placement", func(row *statusevidence.ReadEvidence, _ time.Time) {
			row.Instances[0].Backend.NamespaceUID = "foreign-ns"
		}, routeledger.ErrUnavailable},
		{"inconsistent workload UID", func(row *statusevidence.ReadEvidence, _ time.Time) {
			row.Instances[0].WorkloadUID = "other-workload-uid"
		}, routeledger.ErrUnavailable},
		{"partial workload UID", func(row *statusevidence.ReadEvidence, _ time.Time) {
			row.Instances[0].WorkloadUID = ""
		}, routeledger.ErrUnavailable},
		{"invalid workload UID", func(row *statusevidence.ReadEvidence, _ time.Time) {
			for i := range row.Instances {
				row.Instances[i].WorkloadUID = "foreign/workload"
			}
		}, routeledger.ErrUnavailable},
		{"not ready", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Instances[0].Ready = false }, routeledger.ErrStale},
		{"older generation", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Instances[0].Generation-- }, routeledger.ErrStale},
		{"older revision", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Instances[0].Revision-- }, routeledger.ErrStale},
		{"wrong image digest", func(row *statusevidence.ReadEvidence, _ time.Time) {
			row.Instances[0].ImageDigest = "sha256:" + strings.Repeat("c", 64)
		}, routeledger.ErrStale},
		{"unverified runtime manifest", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Instances[0].RuntimeImageVerified = false }, routeledger.ErrStale},
		{"wrong fingerprint", func(row *statusevidence.ReadEvidence, _ time.Time) {
			row.Instances[0].AppliedFingerprint = "sha256:" + strings.Repeat("c", 64)
		}, routeledger.ErrStale},
		{"missing binding profile", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Instances[0].ProfileID = "" }, routeledger.ErrStale},
		{"regressed Vault version", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Instances[0].Bindings[0].Version = "1" }, routeledger.ErrStale},
		{"configuration in the wrong slot", func(row *statusevidence.ReadEvidence, _ time.Time) { row.Instances[0].Bindings[1].Slot = "SECRET" }, routeledger.ErrStale},
		{"extra binding", func(row *statusevidence.ReadEvidence, _ time.Time) {
			row.Instances[0].Bindings = append(row.Instances[0].Bindings, row.Instances[0].Bindings[0])
		}, routeledger.ErrStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoutePoolFixture(t)
			tc.change(&f.result.Items[0], f.query.Selection.ObservedAt)
			if got, err := f.authority.AuthorizeRoutePool(t.Context(), f.query); !errors.Is(err, tc.want) || got != nil || f.reads != 1 {
				t.Fatalf("AuthorizeRoutePool backends = %v, error = %v, reads = %d, want %v after one evidence read", got, err, f.reads, tc.want)
			}
		})
	}
}

func TestRoutePoolAuthorityRejectsChangedScopeCountAndTarget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*routePoolFixture)
		want   error
	}{
		{"wrong evidence scope", func(f *routePoolFixture) { f.result.Scope.SpecRevision-- }, routeledger.ErrUnavailable},
		{"extra evidence", func(f *routePoolFixture) { f.result.Items = append(f.result.Items, f.result.Items[0]) }, routeledger.ErrUnavailable},
		{"generation changed during read", func(f *routePoolFixture) {
			f.onRead = func() { f.source.reply.Target.Generation++ }
		}, routeledger.ErrStale},
		{"snapshot changed at the same tuple", func(f *routePoolFixture) {
			f.onRead = func() {
				f.source.reply.Current = routeAuthoritySnapshot(t, f.query.Fence.Revision,
					&ioriv1.ExternalRef{Id: f.query.Scope.RouteID, Version: f.query.Scope.RouteVersion})
			}
		}, routeledger.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRoutePoolFixture(t)
			tc.change(f)
			if got, err := f.authority.AuthorizeRoutePool(t.Context(), f.query); !errors.Is(err, tc.want) || got != nil {
				t.Fatalf("AuthorizeRoutePool backends = %v, error = %v, want %v", got, err, tc.want)
			}
		})
	}
}

type routePoolFixture struct {
	authority *RoutePoolAuthority
	source    *targetFixture
	query     routeledger.PoolQuery
	result    statusevidence.ReadResult
	inventory []store.FenceTarget
	request   statusevidence.ReadRequest
	reads     int
	onRead    func()
}

func newRoutePoolFixture(t *testing.T) *routePoolFixture {
	t.Helper()
	route, source, scope, fence, inventory := routeAuthorityFixture(t)
	workload := store.FenceTarget{Kind: "workloads", TargetID: "selected-workload"}
	inventory, digest, ok := store.CanonicalFenceTargets(append(inventory, workload, store.FenceTarget{Kind: "workloads", TargetID: "other-workload"}))
	if !ok {
		t.Fatal("invalid pool fixture inventory")
	}
	source.reply.ProtectedTargets = nil
	for _, target := range inventory {
		source.reply.ProtectedTargets = append(source.reply.ProtectedTargets, &ioriv1.FenceTarget{Kind: target.Kind, TargetId: target.TargetID})
	}
	source.reply.ProtectedTargetsDigest, fence.TargetsDigest = digest, digest
	current := source.reply.Current
	component := current.Spec.Components[0]
	component.Replicas = proto.Int32(2)
	component.Bindings = []*ioriv1.EnvBinding{
		{Kind: "secret", EnvName: "SECRET", Ref: &ioriv1.ExternalRef{Id: "ise-00000000000000001", Version: "2"}, Key: "secret"},
		{Kind: "config", EnvName: "CONFIG", Ref: &ioriv1.ExternalRef{Id: "icf-00000000000000001", Version: "3"}, Key: "setting"},
	}
	unrelated := proto.CloneOf(component)
	unrelated.ComponentId, unrelated.Route = "other", &ioriv1.ExternalRef{Id: "other-route", Version: scope.RouteVersion}
	current.Spec.Components = append(current.Spec.Components, unrelated)
	normalized := normalizePoolFixtureSnapshot(t, current)
	observedAt := time.Now().UTC().Truncate(time.Millisecond)
	f := &routePoolFixture{source: source, inventory: inventory, query: routeledger.PoolQuery{Scope: scope, Fence: fence},
		result: statusevidence.ReadResult{Scope: statusevidence.Scope{Address: scope.Address, AssignmentGeneration: fence.Generation,
			SpecRevision: fence.Revision, ProtectedTargetsDigest: digest}, Items: []statusevidence.ReadEvidence{{
			ID: routePoolEvidenceID, Kind: statusevidence.KindInstances, Target: workload, Result: statusevidence.Confirmed,
			SnapshotID: "snapshot", SlotEpoch: 17, ValidFrom: observedAt.Add(-time.Second), ValidThrough: observedAt, MeasuredAt: observedAt, ReadAt: observedAt,
		}}}}
	f.query.Selection.InstanceIDs, f.query.Selection.ObservedAt = []string{"pod-b", "pod-a"}, observedAt
	image, err := spec.ParseImage(component.Image)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range f.query.Selection.InstanceIDs {
		f.result.Items[0].Instances = append(f.result.Items[0].Instances, statusevidence.Instance{
			InstanceID: id, Backend: statusevidence.Backend{PodUID: id, ClusterID: "readback-cluster", NamespaceUID: "readback-ns"},
			WorkloadUID: "workload-uid",
			Generation:  fence.Generation, Revision: fence.Revision, Ready: true, AppliedFingerprint: normalized.ComponentFingerprints["web"],
			ImageDigest: image.Digest, RuntimeImageDigest: "sha256:" + strings.Repeat("b", 64), RuntimeImageVerified: true,
			ProfileID: "profile-1", LaunchPlanDigest: "sha256:" + strings.Repeat("d", 64),
			Bindings: []statusevidence.Binding{{Kind: "secret", ID: "ise-00000000000000001", Version: "2", Slot: "SECRET"},
				{Kind: "config", ID: "icf-00000000000000001", Version: "3", Slot: "CONFIG"}},
		})
	}
	f.authority, err = NewRoutePoolAuthority(route, f, workload.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func normalizePoolFixtureSnapshot(t *testing.T, current *ioriv1.SpecSnapshot) spec.Normalized {
	t.Helper()
	normalized, err := spec.NormalizeV1(current.Spec, current.NormalizationVersion)
	if err != nil {
		t.Fatal(err)
	}
	current.Spec, current.SpecDigest = normalized.Spec, normalized.Digest
	current.ComponentFingerprints = nil
	for _, component := range normalized.Spec.Components {
		current.ComponentFingerprints = append(current.ComponentFingerprints, &ioriv1.ComponentFingerprint{
			ComponentId: component.ComponentId, Fingerprint: normalized.ComponentFingerprints[component.ComponentId],
		})
	}
	return normalized
}

func (f *routePoolFixture) ReadStatusEvidence(_ context.Context, request statusevidence.ReadRequest) (statusevidence.ReadResult, error) {
	f.reads++
	f.request = request
	if f.onRead != nil {
		f.onRead()
	}
	return f.result, nil
}
