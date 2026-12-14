// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package statusevidence

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type statusAuthorityFunc func(context.Context, ReadRequest) (ReadResult, error)

func (f statusAuthorityFunc) ReadStatusEvidence(ctx context.Context, req ReadRequest) (ReadResult, error) {
	return f(ctx, req)
}

type checkedStatusAuthority struct {
	statusAuthorityFunc
	verify func(CurrentWorkload) error
}

func (a checkedStatusAuthority) VerifyCurrentWorkload(_ context.Context, query CurrentWorkload) error {
	return a.verify(query)
}

func TestWebEvidenceRequiresOneAuthoritativeMeasurement(t *testing.T) {
	dig := "sha256:" + strings.Repeat("1", 64)
	fingerprint := "sha256:" + strings.Repeat("2", 64)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	backend := Backend{ClusterID: "cluster", NamespaceUID: "namespace", PodUID: "pod"}
	instance := Instance{
		InstanceID: "pod", ImageDigest: dig, RuntimeImageDigest: dig, AppliedFingerprint: fingerprint,
		Generation: 1, Revision: 2, Ready: true, Backend: backend,
	}
	declared := &ioriv1.ComponentSpec{
		ComponentId: "catalog", Kind: "web", Image: "registry.example/catalog@" + dig, Replicas: proto.Int32(1),
		Route: &ioriv1.ExternalRef{Id: "route", Version: "v1"},
	}
	claim := &ioriv1.InstanceEvidence{
		InstanceId: "pod", Revision: 2, ImageDigest: dig, RuntimeImageDigest: dig, AppliedFingerprint: fingerprint,
	}
	declaration := &ioriv1.SpecSnapshot{
		Revision: 2, Spec: &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{declared}},
		ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: "catalog", Fingerprint: fingerprint}},
	}
	protected := []store.FenceTarget{{Kind: "workloads", TargetID: "workloads"}, {Kind: "routes", TargetID: "routes"}}
	query := Query{Spec: declaration, DesiredRevision: 2, ProtectedTargets: protected, Now: now}
	report := &ioriv1.StatusReport{
		AssignmentGeneration: 1, SpecRevision: 2, Sequence: 1, ObservedAt: timestamppb.New(now),
		Components: []*ioriv1.ComponentObservation{{
			ComponentId: "catalog", Kind: "web", State: "ready", ReadyInstances: []*ioriv1.InstanceEvidence{claim},
			Route: &ioriv1.RouteEvidence{
				Ref: proto.CloneOf(declared.Route), Endpoint: "https://app.example", DestinationSnapshotId: "route-snapshot",
				ActiveDestinations: []*ioriv1.InstanceEvidence{proto.CloneOf(claim)},
				ProbeHttpStatus:    proto.Int32(200), ProbeVerifiedRevision: proto.Int64(2),
			},
		}},
	}
	route := &Route{
		RouteID: "route", RouteVersion: "v1", ComponentID: "catalog", Endpoint: "https://app.example",
		EdgeConfigVersion: "config-version", InstalledFence: &Fence{Generation: 1, Revision: 2},
		Destinations: []Destination{{ID: "target", Accepting: true, Backend: backend, Instance: &instance}},
		Probe: &Probe{
			ID: "probe", SnapshotID: "route-snapshot", EdgeConfigVersion: "config-version", Backend: backend,
			StartedAt: now.Add(-time.Second), CompletedAt: now.Add(-time.Millisecond), TLSVerified: true, HTTPStatus: 200,
		},
	}

	tests := []struct {
		name     string
		replicas int32
		mutate   func(*ioriv1.StatusReport, *ReadResult) error
		complete bool
		reason   string
		history  bool
		liveErr  error
	}{
		{name: "all facts cover the reported point", replicas: 1, complete: true},
		{name: "superseded declaration still reads historical facts", replicas: 1, complete: true, history: true},
		{name: "changed current pod prevents readiness", replicas: 1, reason: "EVIDENCE_INVALID", liveErr: ErrCurrentWorkloadMismatch},
		{name: "unavailable current readback is retryable", replicas: 1, reason: "DEPENDENCY_UNAVAILABLE", liveErr: errors.New("private readback error")},
		{name: "healthy HTTPS with one of three replicas", replicas: 3},
		{name: "genuine facts have no shared reported point", replicas: 1, mutate: func(_ *ioriv1.StatusReport, reply *ReadResult) error {
			reply.Items[0].ValidThrough = now.Add(-time.Millisecond)
			return nil
		}},
		{name: "owner transport unavailable", replicas: 1, reason: "DEPENDENCY_UNAVAILABLE", mutate: func(_ *ioriv1.StatusReport, _ *ReadResult) error {
			return errors.New("sensitive owner connection detail")
		}},
		{name: "effect owner denies exact facts", replicas: 1, reason: "EVIDENCE_INVALID", mutate: func(_ *ioriv1.StatusReport, reply *ReadResult) error {
			reply.Items[0].Result = MissingOrMismatch
			return nil
		}},
		{name: "owner is outside the pinned inventory", replicas: 1, reason: "DEPENDENCY_UNAVAILABLE", mutate: func(_ *ioriv1.StatusReport, reply *ReadResult) error {
			reply.Items[0].Target.TargetID = "unrelated-workload-owner"
			return nil
		}},
		{name: "an HTTPS response from another backend cannot establish revision", replicas: 1, reason: "EVIDENCE_INVALID", mutate: func(_ *ioriv1.StatusReport, reply *ReadResult) error {
			probe := *reply.Items[1].Route.Probe
			probe.Backend.PodUID = "other-pod"
			reply.Items[1].Route.Probe = &probe
			return nil
		}},
		{name: "a fresh read of an old route snapshot does not advance freshness", replicas: 1, reason: "EVIDENCE_INVALID", mutate: func(_ *ioriv1.StatusReport, reply *ReadResult) error {
			reply.Items[1].MeasuredAt = now.Add(-time.Millisecond)
			reply.Items[1].ValidThrough = reply.Items[1].MeasuredAt
			return nil
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			query := query
			query.Spec = proto.CloneOf(declaration)
			query.Spec.Spec.Components[0].Replicas = proto.Int32(tc.replicas)
			if tc.history {
				query.DesiredRevision++
			}
			input := proto.CloneOf(report)
			authority := statusAuthorityFunc(func(_ context.Context, req ReadRequest) (ReadResult, error) {
				if req.Historical != tc.history || req.Scope.SpecRevision != 2 || len(req.Items) != 2 ||
					req.Items[0].Kind != KindInstances || req.Items[1].Kind != KindRoute ||
					req.Items[0].ComponentID != "catalog" || !req.Items[0].ObservedAt.Equal(now) ||
					len(req.Items[0].InstanceIDs) != 1 || req.Items[0].InstanceIDs[0] != "pod" ||
					req.Items[1].RouteID != "route" || req.Items[1].SnapshotID != "route-snapshot" {
					t.Fatalf("unexpected read-back selectors: %+v", req.Items)
				}
				ownerRoute := *route
				reply := ReadResult{Scope: req.Scope, Items: []ReadEvidence{
					{ID: req.Items[0].ID, Kind: KindInstances, Result: Confirmed, Target: protected[0], SnapshotID: "instances",
						MeasuredAt: now, ReadAt: now, ValidFrom: now.Add(-2 * time.Second), ValidThrough: now, Instances: []Instance{instance}},
					{ID: req.Items[1].ID, Kind: KindRoute, Result: Confirmed, Target: protected[1], SnapshotID: "route-snapshot",
						MeasuredAt: now, ReadAt: now, ValidFrom: now.Add(-2 * time.Second), ValidThrough: now, Route: &ownerRoute},
				}}
				if tc.mutate != nil {
					return reply, tc.mutate(input, &reply)
				}
				return reply, nil
			})
			calls := 0
			checked := checkedStatusAuthority{statusAuthorityFunc: authority, verify: func(current CurrentWorkload) error {
				calls++
				if current.DeclaredImage != declared.Image || !current.ObservedAt.Equal(now) ||
					current.Point.SnapshotID != "instances" || !current.Point.ValidThrough.Equal(now) ||
					current.RouteID != "route" || current.RouteVersion != "v1" || current.RouteTarget != protected[1] {
					t.Fatalf("current readback has the wrong point or declaration: %+v", current)
				}
				return tc.liveErr
			}}
			result, err := Evaluate(t.Context(), checked, query, input)
			if got := evidenceReason(err); got != tc.reason {
				t.Fatalf("wanted reason %q, got %q (%v)", tc.reason, got, err)
			}
			if tc.reason == "" {
				if result.Complete != tc.complete || len(result.Routes) != 1 ||
					result.Observation.GetComponents()[0].GetMatchingReadyReplicas() != 1 ||
					(result.Observation.GetComponents()[0].VerifiedEndpoint != nil) != tc.complete {
					t.Fatalf("unexpected positive facts: %+v; observation=%v", result, result.Observation)
				}
			}
			if want := (tc.complete && !tc.history) || tc.liveErr != nil; (calls == 1) != want || calls > 1 {
				t.Fatalf("current readback called %d times, expected one: %v", calls, want)
			}
		})
	}
}

func evidenceReason(err error) string {
	for _, detail := range status.Convert(err).Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok {
			return info.GetReason()
		}
	}
	return ""
}

func TestHTTPSReadinessJoinsAllActiveBackends(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	digest := "sha256:" + strings.Repeat("1", 64)
	fingerprint := "sha256:" + strings.Repeat("2", 64)
	ref := &ioriv1.ExternalRef{Id: "route", Version: "v1"}
	declaration := &ioriv1.SpecSnapshot{
		Revision: 2,
		Spec: &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{{
			ComponentId: "catalog", Kind: "web", Image: "registry.example/catalog@" + digest, Replicas: proto.Int32(1), Route: ref,
		}}},
		ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: "catalog", Fingerprint: fingerprint}},
	}
	protected := []store.FenceTarget{{Kind: "workloads", TargetID: "workloads"}, {Kind: "routes", TargetID: "routes"}}
	query := Query{Spec: declaration, DesiredRevision: 2, ProtectedTargets: protected, Now: now,
		LoadSpec: func(_ context.Context, revision int64) (*ioriv1.SpecSnapshot, error) {
			if revision != 1 {
				return nil, store.ErrNotFound
			}
			snapshot := proto.CloneOf(declaration)
			snapshot.Revision = revision
			return snapshot, nil
		},
	}
	instance := func(uid string) Instance {
		return Instance{InstanceID: uid, ImageDigest: digest, RuntimeImageDigest: digest, AppliedFingerprint: fingerprint,
			Generation: 2, Revision: 2, Ready: true, Backend: Backend{ClusterID: "cluster", NamespaceUID: "namespace", PodUID: uid}}
	}
	claim := func(pod Instance) *ioriv1.InstanceEvidence {
		return &ioriv1.InstanceEvidence{InstanceId: pod.InstanceID, Revision: pod.Revision, ImageDigest: pod.ImageDigest,
			RuntimeImageDigest: pod.RuntimeImageDigest, AppliedFingerprint: pod.AppliedFingerprint}
	}
	first, second, spare := instance("pod-a"), instance("pod-b"), instance("pod-c")
	wrongNamespace := first
	wrongNamespace.Backend.NamespaceUID = "other-namespace"
	wrongGeneration := first
	wrongGeneration.Generation = 1

	for _, tc := range []struct {
		name, routeState, diagnostic, reason string
		workloads                            []Instance
		drainingProbe, drainingSecond        bool
		previousGeneration, previousRevision bool
		ready                                bool
	}{
		{name: "every backend independently verified", workloads: []Instance{second, first}, routeState: "current", ready: true},
		{name: "verified spare without traffic is allowed", workloads: []Instance{second, spare, first}, routeState: "current", ready: true},
		{name: "only the probed backend verified", workloads: []Instance{first}, routeState: "current", diagnostic: "ROUTE_UNVERIFIED"},
		{name: "only an unrelated workload verified", workloads: []Instance{spare}, routeState: "current", diagnostic: "ROUTE_UNVERIFIED"},
		{name: "workload evidence absent", routeState: "current", diagnostic: "ROUTE_UNVERIFIED"},
		{name: "in-flight backend missing from workload evidence", workloads: []Instance{first}, drainingSecond: true, routeState: "current", diagnostic: "ROUTE_UNVERIFIED"},
		{name: "verified in-flight backend included in joined set", workloads: []Instance{first, second}, drainingSecond: true, routeState: "current", ready: true},
		{name: "probe attributed to a draining backend", workloads: []Instance{first, second}, drainingProbe: true, routeState: "current", diagnostic: "PROBE_FAILED"},
		{name: "both backends draining", workloads: []Instance{first, second}, drainingProbe: true, drainingSecond: true, routeState: "current", diagnostic: "PROBE_FAILED"},
		{name: "route and workload disagree on the full backend identity", workloads: []Instance{wrongNamespace, second}, reason: "EVIDENCE_INVALID"},
		{name: "route and workload disagree on generation", workloads: []Instance{wrongGeneration, second}, reason: "EVIDENCE_INVALID"},
		{name: "previous generation still carries current revision traffic", workloads: []Instance{first}, previousGeneration: true, drainingSecond: true, routeState: "current", diagnostic: "ROUTE_UNVERIFIED"},
		{name: "previous revision still carries traffic", workloads: []Instance{first}, previousRevision: true, drainingSecond: true, routeState: "mixed", diagnostic: "MIXED_TRAFFIC"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := second
			if tc.previousGeneration {
				backend.Generation = 1
			}
			serving := []int64{2}
			if tc.previousRevision {
				backend.Revision = 1
				serving = []int64{1, 2}
			}
			destinations := []Destination{
				{ID: "target-a", Accepting: !tc.drainingProbe, InFlight: 1, Backend: first.Backend, Instance: &first},
				{ID: "target-b", Accepting: !tc.drainingSecond, InFlight: 1, Backend: backend.Backend, Instance: &backend},
			}
			component := &ioriv1.ComponentObservation{ComponentId: "catalog", Kind: "web", State: "ready", Route: &ioriv1.RouteEvidence{
				Ref: ref, Endpoint: "https://app.example", DestinationSnapshotId: "route-snapshot",
				ActiveDestinations: []*ioriv1.InstanceEvidence{claim(first), claim(backend)},
				ProbeHttpStatus:    proto.Int32(200), ProbeVerifiedRevision: proto.Int64(2),
			}}
			for _, workload := range tc.workloads {
				component.ReadyInstances = append(component.ReadyInstances, claim(workload))
			}
			report := &ioriv1.StatusReport{AssignmentGeneration: 2, SpecRevision: 2, Sequence: 1, ObservedAt: timestamppb.New(now),
				Components: []*ioriv1.ComponentObservation{component}}
			owner := statusAuthorityFunc(func(_ context.Context, req ReadRequest) (ReadResult, error) {
				reply := ReadResult{Scope: req.Scope}
				for _, item := range req.Items {
					row := ReadEvidence{ID: item.ID, Kind: item.Kind, Result: Confirmed, MeasuredAt: now, ReadAt: now,
						ValidFrom: now.Add(-2 * time.Second), ValidThrough: now}
					switch item.Kind {
					case KindInstances:
						row.Target, row.SnapshotID, row.Instances = protected[0], "instances", tc.workloads
					case KindRoute:
						row.Target, row.SnapshotID = protected[1], "route-snapshot"
						row.Route = &Route{RouteID: "route", RouteVersion: "v1", ComponentID: "catalog", Endpoint: "https://app.example",
							EdgeConfigVersion: "edge", InstalledFence: &Fence{Generation: 2, Revision: 2}, Destinations: destinations,
							Probe: &Probe{ID: "probe", SnapshotID: row.SnapshotID, EdgeConfigVersion: "edge", Backend: first.Backend,
								StartedAt: now.Add(-time.Second), CompletedAt: now.Add(-time.Millisecond), TLSVerified: true, HTTPStatus: 200}}
					default:
						t.Fatalf("unexpected evidence selector: %+v", item)
					}
					reply.Items = append(reply.Items, row)
				}
				return reply, nil
			})
			got, err := Evaluate(t.Context(), owner, query, report)
			if tc.reason != "" {
				if reason := evidenceReason(err); reason != tc.reason {
					t.Fatalf("got %q (%v), want %q", reason, err, tc.reason)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			observed := got.Observation.GetComponents()[0]
			if got.Complete != tc.ready || (observed.GetState() == "ready") != tc.ready || (observed.VerifiedEndpoint != nil) != tc.ready ||
				observed.GetMatchingReadyReplicas() != int32(len(tc.workloads)) || observed.GetRoute().GetState() != tc.routeState {
				t.Fatalf("unexpected readiness: complete=%v, observation=%v", got.Complete, observed)
			}
			if len(got.Routes) != 1 || !slices.Equal(observed.GetRoute().GetServingRevisions(), serving) ||
				!slices.Equal(got.Routes[0].ServingRevisions, serving) || got.Routes[0].ActiveDestinationCount != 2 ||
				got.Routes[0].HasPreviousGeneration != tc.previousGeneration {
				t.Fatalf("unexpected traffic attribution: %+v; observation=%v", got.Routes, observed)
			}
			if tc.diagnostic != "" && !slices.ContainsFunc(got.Diagnostics, func(d *ioriv1.Diagnostic) bool {
				return d.GetCode() == tc.diagnostic && d.GetComponentId() == "catalog" && d.GetNextAction() == "wait_for_reconciliation"
			}) {
				t.Fatalf("missing %s diagnostic: %v", tc.diagnostic, got.Diagnostics)
			}
		})
	}
}

func TestRetirementEvidenceNeedsTheFullSnapshotAndCurrentFence(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	dig := "sha256:" + strings.Repeat("1", 64)
	fingerprint := "sha256:" + strings.Repeat("2", 64)
	target := store.FenceTarget{Kind: "routes", TargetID: "routes"}
	query := Query{
		DesiredRevision: 2, Now: now, ProtectedTargets: []store.FenceTarget{target},
		Retirements: []store.RouteRetirement{{RouteID: "old-route", RouteVersion: "v1", RemovedAtRevision: 2}},
		Spec: &ioriv1.SpecSnapshot{
			Revision: 2,
			Spec: &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{{
				ComponentId: "catalog", Kind: "web", Image: "registry.example/catalog@" + dig, Replicas: proto.Int32(1),
			}}},
			ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: "catalog", Fingerprint: fingerprint}},
		},
	}
	tests := []struct {
		name           string
		age            time.Duration
		fence          *Fence
		submittedFence int64
		destinations   []Destination
		submittedCount int32
		allowedFence   int64
		reason         string
	}{
		{name: "fresh zero and exact same-snapshot fence", fence: &Fence{Generation: 2, Revision: 2}, submittedFence: 2, allowedFence: 2},
		{name: "zero under an earlier generation", fence: &Fence{Generation: 1, Revision: 2}, submittedFence: 2},
		{name: "stale zero at the freshness boundary", age: Freshness, fence: &Fence{Generation: 2, Revision: 2}, submittedFence: 2},
		{name: "zero without a fence", fence: nil},
		{name: "invented fence", fence: nil, submittedFence: 2, reason: "EVIDENCE_INVALID"},
		{name: "report omits an in-flight destination", destinations: []Destination{{ID: "unattributed", InFlight: 1}}, reason: "EVIDENCE_INVALID"},
		{name: "in-flight destination has unknown attribution", destinations: []Destination{{ID: "unattributed", InFlight: 1}}, submittedCount: 1},
		{name: "malformed full owner snapshot", destinations: []Destination{{ID: "unattributed"}}, submittedCount: 1, reason: "DEPENDENCY_UNAVAILABLE"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			observed := now.Add(-tc.age)
			report := &ioriv1.StatusReport{
				AssignmentGeneration: 2, SpecRevision: 2, Sequence: 1, ObservedAt: timestamppb.New(observed),
				Components: []*ioriv1.ComponentObservation{{ComponentId: "catalog", Kind: "web", State: "pending"}},
				RouteRetirements: []*ioriv1.RouteRetirementObservation{{
					Ref: &ioriv1.ExternalRef{Id: "old-route", Version: "v1"}, RemovedAtRevision: 2,
					DestinationSnapshotId: "retirement-snapshot", ActiveDestinationsForEnvironment: proto.Int32(tc.submittedCount),
					UnattributedDestinationCount: proto.Int32(tc.submittedCount),
				}},
			}
			if tc.submittedFence > 0 {
				report.RouteRetirements[0].InstalledFenceRevision = proto.Int64(tc.submittedFence)
			}
			authority := statusAuthorityFunc(func(_ context.Context, req ReadRequest) (ReadResult, error) {
				if len(req.Items) != 1 || req.Items[0].Kind != KindRetiredRoute || req.Items[0].RemovedAtRevision != 2 ||
					req.Items[0].RouteID != "old-route" || req.Items[0].RouteVersion != "v1" {
					t.Fatalf("unexpected read-back selectors: %+v", req.Items)
				}
				return ReadResult{Scope: req.Scope, Items: []ReadEvidence{{
					ID: req.Items[0].ID, Kind: KindRetiredRoute, Result: Confirmed, Target: target,
					SnapshotID: "retirement-snapshot", MeasuredAt: observed, ReadAt: now,
					Route: &Route{RouteID: "old-route", RouteVersion: "v1", RemovedAtRevision: 2, EdgeConfigVersion: "edge-version",
						InstalledFence: tc.fence, Destinations: tc.destinations},
				}}}, nil
			})
			result, err := Evaluate(t.Context(), authority, query, report)
			if got := evidenceReason(err); got != tc.reason {
				t.Fatalf("wanted reason %q, got %q (%v)", tc.reason, got, err)
			}
			if tc.reason == "" {
				if len(result.Routes) != 1 || result.Routes[0].InstalledFenceRevision != tc.allowedFence ||
					result.Routes[0].ActiveDestinationCount != tc.submittedCount ||
					result.Routes[0].UnattributedDestinationCount != tc.submittedCount {
					t.Fatalf("unexpected retirement evidence: %+v", result.Routes)
				}
			}
		})
	}
}

func TestWorkloadRetirementEvidenceFitsTheWholeReadWindow(t *testing.T) {
	observed := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	imageDigest := "sha256:" + strings.Repeat("1", 64)
	target := store.FenceTarget{Kind: "workloads", TargetID: "slot"}
	query := Query{
		DesiredRevision: 2, Now: observed.Add(7 * time.Second), ProtectedTargets: []store.FenceTarget{target},
		WorkloadRetirements: []store.WorkloadRetirement{{ComponentID: "old", ComponentKind: "worker", RemovedAtRevision: 2}},
		Spec: &ioriv1.SpecSnapshot{
			Revision: 2,
			Spec: &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{{
				ComponentId: "catalog", Kind: "web", Image: "registry.example/catalog@" + imageDigest, Replicas: proto.Int32(1),
			}}},
			ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: "catalog", Fingerprint: imageDigest}},
		},
	}
	report := &ioriv1.StatusReport{
		AssignmentGeneration: 2, SpecRevision: 2, Sequence: 1, ObservedAt: timestamppb.New(observed),
		Components: []*ioriv1.ComponentObservation{{ComponentId: "catalog", Kind: "web", State: "pending"}},
		WorkloadRetirements: []*ioriv1.WorkloadRetirementObservation{{
			ComponentId: "old", RemovedAtRevision: 2, PlacementSnapshotId: "placement-snapshot",
		}},
	}
	for _, tc := range []struct {
		name     string
		measured time.Time
		read     time.Time
		want     string
	}{
		{"complete at boundary", observed.Add(time.Second), observed.Add(5 * time.Second), ""},
		{"runtime read exceeds window", observed.Add(time.Second), observed.Add(5*time.Second + time.Millisecond), "EVIDENCE_INVALID"},
		{"earliest measurement predates report", observed.Add(-time.Millisecond), observed.Add(time.Second), "EVIDENCE_INVALID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authority := statusAuthorityFunc(func(_ context.Context, request ReadRequest) (ReadResult, error) {
				if len(request.Items) != 1 || request.Items[0].Kind != KindRetiredWorkload || request.Items[0].ComponentKind != "worker" {
					t.Fatalf("wrong retirement read-back selector: %v", request.Items)
				}
				return ReadResult{Scope: request.Scope, Items: []ReadEvidence{{
					ID: request.Items[0].ID, Kind: KindRetiredWorkload, Target: target, Result: Confirmed,
					SnapshotID: "placement-snapshot", MeasuredAt: tc.measured, ReadAt: tc.read,
					WorkloadRetirement: &WorkloadRetirement{ComponentID: "old", ComponentKind: "worker", RemovedAtRevision: 2,
						InstalledFence: &Fence{Generation: 2, Revision: 2}, CoverageDigest: imageDigest,
						Slots: []WorkloadRetirementSlot{{TargetID: "slot", ClusterID: "test-cluster", NamespaceUID: "namespace-uid",
							DeploymentUID: "deployment-uid", Disposition: "drained"}},
					},
				}}}, nil
			})
			result, err := Evaluate(t.Context(), authority, query, report)
			if reason := evidenceReason(err); reason != tc.want {
				t.Fatalf("wanted %q, got %q (%v)", tc.want, reason, err)
			}
			if tc.want == "" && (len(result.WorkloadRetirements) != 1 || !result.WorkloadRetirements[0].MeasuredAt.Equal(tc.read)) {
				t.Fatalf("settlement must retain completed read time: %v", result.WorkloadRetirements)
			}
		})
	}
}
