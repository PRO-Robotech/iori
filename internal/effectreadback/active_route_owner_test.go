// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const activeCollectorPeer = "spiffe://d6.test/controller/active-edge"

func TestActiveRouteOwnerUsesSeparateCaptureBudget(t *testing.T) {
	cfg, _ := activeRouteOwnerFixture(t)
	cfg.Timeout = 10 * time.Second
	journal := new(activeRouteJournalTest)
	if _, err := NewActiveRouteOwner(cfg, journal); err != nil {
		t.Fatalf("active collector's configured timeout refused: %v", err)
	}
	cfg.ControllerURI, cfg.ControllerID = "", ""
	if _, err := NewActiveRouteOwner(cfg, journal); !errors.Is(err, errOwnerConfig) {
		t.Fatalf("passive reader accepted a collector timeout: %v", err)
	}
}

func TestActiveRouteOwnerCapturesAndPassivelyReadsExactEvidence(t *testing.T) {
	cfg, packet := activeRouteOwnerFixture(t)
	journal := new(activeRouteJournalTest)
	handler, err := NewActiveRouteOwner(cfg, journal)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	origin := startTransportTestOwner(t, &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", transportTestPeer)},
		ClientCAs:    ca.pool, ClientAuth: tls.RequireAndVerifyClientCert,
	}, handler.ServeHTTP)
	ownerFor := func(peer string) OwnerConfig {
		return OwnerConfig{ID: "routes", Origin: origin, PeerURI: transportTestPeer, RootCAs: ca.pool,
			ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", peer)}
	}
	controller, err := newOwnerConnection(ownerFor(cfg.ControllerURI), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	capture := func(request wireRequest) wireResult {
		t.Helper()
		body, err := controller.read(t.Context(), workloadTestBody(t, request))
		if err != nil {
			t.Fatal(err)
		}
		reply, err := decodeResponse(body, request)
		if err != nil {
			t.Fatal(err)
		}
		return reply.Results[0]
	}
	first, replay := capture(packet), capture(packet)
	if first.Result != statusevidence.Confirmed || replay.Result != statusevidence.Confirmed ||
		first.Value == nil || replay.Value == nil || first.Value.SnapshotID != replay.Value.SnapshotID ||
		!first.Value.MeasuredAt.Equal(replay.Value.MeasuredAt.Time) || !bytes.Equal(first.Value.Data, replay.Value.Data) ||
		first.Value.ValidFrom == nil || replay.Value.ValidFrom == nil || !first.Value.ValidFrom.Equal(replay.Value.ValidFrom.Time) ||
		first.Value.ValidThrough == nil || !first.Value.ValidThrough.Equal(first.Value.MeasuredAt.Time) ||
		first.Value.ReadAt.Before(first.Value.MeasuredAt.Time) {
		t.Fatalf("capture and replay differ: %+v, %+v", first, replay)
	}
	changed := packet
	changed.Scope.SpecRevision++
	if conflict := capture(changed); conflict.Result != statusevidence.Unavailable || conflict.Value != nil {
		t.Fatalf("request ID reuse across revision = %+v", conflict)
	}

	target := packet.Items[0].Target
	client, err := New(Config{InstallationID: cfg.Scope.InstallationID, Owners: []OwnerConfig{ownerFor(cfg.ReaderURI)},
		Targets: []TargetBinding{{Target: target, OwnerID: "routes"}}}, testTargetResolver(func(_ context.Context,
		request statusevidence.ReadRequest) ([]TargetSelection, error) {
		selections := make([]TargetSelection, len(request.Items))
		for i, item := range request.Items {
			selections[i] = TargetSelection{ItemID: item.ID, Target: target}
		}
		return selections, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	item := statusevidence.ReadItem{ID: "route-1", Kind: statusevidence.KindRoute,
		ComponentID: cfg.ComponentID, RouteID: cfg.Scope.RouteID, RouteVersion: cfg.Scope.RouteVersion,
		SnapshotID: first.Value.SnapshotID}
	wrong := item
	wrong.ID, wrong.SnapshotID = "missing", "missing-snapshot"
	read := statusevidence.ReadRequest{Scope: statusevidence.Scope{
		Address: cfg.Scope.Address, AssignmentGeneration: int64(packet.Scope.AssignmentGeneration),
		SpecRevision: int64(packet.Scope.SpecRevision), ProtectedTargetsDigest: packet.Scope.ProtectedTargetsDigest,
	}, ProtectedTargets: []store.FenceTarget{target}, Items: []statusevidence.ReadItem{item, wrong}}
	reply, err := client.ReadStatusEvidence(t.Context(), read)
	if err != nil || len(reply.Items) != 2 {
		t.Fatalf("readback = %+v, %v", reply, err)
	}
	row, missing := reply.Items[0], reply.Items[1]
	if row.Result != statusevidence.Confirmed || row.SnapshotID != item.SnapshotID || row.Route == nil ||
		!row.MeasuredAt.Equal(first.Value.MeasuredAt.Time) || !row.ValidFrom.Equal(first.Value.ValidFrom.Time) ||
		!row.ValidThrough.Equal(row.MeasuredAt) || missing.Result != statusevidence.MissingOrMismatch || missing.Route != nil {
		t.Fatalf("readback = %+v, missing = %+v", row, missing)
	}
	otherRevision := read
	otherRevision.Scope.SpecRevision++
	otherRevision.Items = []statusevidence.ReadItem{item}
	other, err := client.ReadStatusEvidence(t.Context(), otherRevision)
	if err != nil || len(other.Items) != 1 || other.Items[0].Result != statusevidence.MissingOrMismatch || other.Items[0].Route != nil {
		t.Fatalf("snapshot read across revision = %+v, %v", other, err)
	}
	journal.mu.Lock()
	defer journal.mu.Unlock()
	snapshot := journal.saved[item.SnapshotID]
	if journal.captures != 3 || journal.reads != 2 || journal.controllerID != cfg.ControllerID {
		t.Fatalf("journal calls = %d capture, %d read, controller %q", journal.captures, journal.reads, journal.controllerID)
	}
	if row.Route.Endpoint != cfg.Endpoint || row.Route.EdgeConfigVersion != "edge-7" || row.Route.ComponentID != cfg.ComponentID ||
		row.Route.InstalledFence == nil || row.Route.InstalledFence.Generation != read.Scope.AssignmentGeneration ||
		row.Route.InstalledFence.Revision != read.Scope.SpecRevision || len(row.Route.Destinations) != len(snapshot.Destinations) {
		t.Fatalf("route facts = %+v", row.Route)
	}
	for i, got := range row.Route.Destinations {
		want := snapshot.Destinations[i]
		if got.Backend != want.Backend || got.Accepting != want.Accepting || got.InFlight != want.InFlight ||
			got.Instance == nil || got.Instance.Backend != want.Instance.Backend || got.Instance.InstanceID != want.Backend.PodUID ||
			got.Instance.Generation != want.Instance.Generation || got.Instance.Revision != want.Instance.Revision ||
			got.Instance.ImageDigest != want.Instance.ImageDigest || got.Instance.RuntimeImageDigest != want.Instance.RuntimeImageDigest ||
			got.Instance.AppliedFingerprint != want.Instance.AppliedFingerprint || !got.Instance.RuntimeImageVerified {
			t.Fatalf("destination %d = %+v, original = %+v", i, got, want)
		}
	}
	probe := row.Route.Probe
	if probe == nil || !probe.TLSVerified || probe.SnapshotID != snapshot.SnapshotID || probe.EdgeConfigVersion != "edge-7" ||
		probe.ID != snapshot.Probe.Claim.RequestID || probe.Backend != snapshot.Probe.Claim.Backend ||
		probe.HTTPStatus != int32(snapshot.Probe.Outcome.Status) || !probe.StartedAt.Equal(snapshot.Probe.Outcome.StartedAt) ||
		!probe.CompletedAt.Equal(snapshot.Probe.Outcome.CompletedAt) {
		t.Fatalf("probe witness = %+v, original = %+v", probe, snapshot.Probe)
	}
}

func TestActiveRouteOwnerRejectsForeignAndMalformedRequestsBeforeLedger(t *testing.T) {
	ca := newTransportTestCA(t)
	for _, test := range []struct {
		name   string
		peer   string
		change func(*wireRequest)
		status int
	}{
		{"unknown peer", "spiffe://d6.test/controller/other", nil, http.StatusForbidden},
		{"reader cannot capture", jobReadPeer, nil, http.StatusBadRequest},
		{"foreign installation", activeCollectorPeer, func(p *wireRequest) { p.Scope.InstallationID = "other" }, http.StatusForbidden},
		{"foreign account", activeCollectorPeer, func(p *wireRequest) { p.Scope.Address.AccountID = "other" }, http.StatusForbidden},
		{"foreign project", activeCollectorPeer, func(p *wireRequest) { p.Scope.Address.ProjectID = "other" }, http.StatusForbidden},
		{"foreign application", activeCollectorPeer, func(p *wireRequest) {
			p.Scope.Address.ApplicationID = "iap-00000000000000002"
		}, http.StatusForbidden},
		{"foreign environment", activeCollectorPeer, func(p *wireRequest) {
			p.Scope.Address.EnvironmentID = "ien-00000000000000002"
		}, http.StatusForbidden},
		{"foreign target", activeCollectorPeer, func(p *wireRequest) { p.Items[0].Target.TargetID = "other" }, http.StatusForbidden},
		{"foreign route", activeCollectorPeer, func(p *wireRequest) {
			p.Items[0].Selector = json.RawMessage(`{"ref":{"id":"other","version":"v1"},"componentId":"web"}`)
		}, http.StatusForbidden},
		{"foreign route version", activeCollectorPeer, func(p *wireRequest) {
			p.Items[0].Selector = json.RawMessage(`{"ref":{"id":"active","version":"v2"},"componentId":"web"}`)
		}, http.StatusForbidden},
		{"foreign component", activeCollectorPeer, func(p *wireRequest) {
			p.Items[0].Selector = json.RawMessage(`{"ref":{"id":"active","version":"v1"},"componentId":"other"}`)
		}, http.StatusForbidden},
		{"retired kind", activeCollectorPeer, func(p *wireRequest) { p.Items[0].Kind = statusevidence.KindRetiredRoute }, http.StatusBadRequest},
		{"retired episode", activeCollectorPeer, func(p *wireRequest) {
			p.Items[0].Selector = json.RawMessage(`{"ref":{"id":"active","version":"v1"},"componentId":"web","removedAtRevision":"0"}`)
		}, http.StatusBadRequest},
		{"controller cannot read by ID", activeCollectorPeer, func(p *wireRequest) {
			p.Items[0].Selector = routeSelector{Ref: selectorRef{ID: "active", Version: "v1"}, ComponentID: "web", SnapshotID: "prior"}
		}, http.StatusBadRequest},
		{"explicit empty capture ID", activeCollectorPeer, func(p *wireRequest) {
			p.Items[0].Selector = routeSelector{Ref: selectorRef{ID: "active", Version: "v1"}, ComponentID: "web"}
		}, http.StatusBadRequest},
		{"controller cannot batch", activeCollectorPeer, func(p *wireRequest) {
			p.Items = append(p.Items, p.Items[0])
			p.Items[1].ItemID = "other"
		}, http.StatusBadRequest},
		{"reader exceeds batch limit", jobReadPeer, func(p *wireRequest) {
			read := p.Items[0]
			read.Selector = routeSelector{Ref: selectorRef{ID: "active", Version: "v1"}, ComponentID: "web", SnapshotID: "prior"}
			p.Items = make([]wireItem, maxBatchItems+1)
			for i := range p.Items {
				p.Items[i] = read
				p.Items[i].ItemID = "route-" + strconv.Itoa(i)
			}
		}, http.StatusBadRequest},
		{"duplicate reader item ID", jobReadPeer, func(p *wireRequest) {
			p.Items[0].Selector = routeSelector{Ref: selectorRef{ID: "active", Version: "v1"}, ComponentID: "web", SnapshotID: "prior"}
			p.Items = append(p.Items, p.Items[0])
		}, http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, packet := activeRouteOwnerFixture(t)
			journal := new(activeRouteJournalTest)
			handler, err := NewActiveRouteOwner(cfg, journal)
			if err != nil {
				t.Fatal(err)
			}
			if test.change != nil {
				test.change(&packet)
			}
			response := retiredRouteOwnerRequest(t, handler, ca, test.peer, packet)
			if response.Code != test.status || journal.captures != 0 || journal.reads != 0 {
				t.Fatalf("HTTP %d, ledger calls (%d capture, %d read)", response.Code, journal.captures, journal.reads)
			}
		})
	}
}

func TestActiveRouteOwnerFailsClosedOnInvalidSnapshot(t *testing.T) {
	ca := newTransportTestCA(t)
	for _, test := range []struct {
		name   string
		change func(*routeledger.ActiveSnapshot)
	}{
		{"foreign endpoint", func(s *routeledger.ActiveSnapshot) { s.Endpoint = "https://other.test/" }},
		{"foreign scope", func(s *routeledger.ActiveSnapshot) { s.Query.Scope.Address.AccountID = "other" }},
		{"foreign revision", func(s *routeledger.ActiveSnapshot) { s.Query.Revision++ }},
		{"mismatched destination backend", func(s *routeledger.ActiveSnapshot) { s.Destinations[0].Instance.Backend.PodUID = "other" }},
		{"missing probe claim", func(s *routeledger.ActiveSnapshot) { s.Probe.Claim = routeledger.Claim{} }},
		{"foreign probe fence", func(s *routeledger.ActiveSnapshot) { s.Probe.Claim.Fence.TargetsDigest = "other" }},
		{"foreign probe controller", func(s *routeledger.ActiveSnapshot) { s.Probe.Claim.Fence.ControllerID = "other" }},
		{"foreign probe edge", func(s *routeledger.ActiveSnapshot) { s.Probe.Claim.EdgeVersion++ }},
		{"failed HTTPS probe", func(s *routeledger.ActiveSnapshot) { s.Probe.Outcome.Status = http.StatusBadGateway }},
		{"probe outside interval", func(s *routeledger.ActiveSnapshot) { s.ValidFrom = s.Probe.Outcome.StartedAt.Add(time.Microsecond) }},
		{"probe routed to draining destination", func(s *routeledger.ActiveSnapshot) { s.Probe.Claim.Backend = s.Destinations[1].Backend }},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, packet := activeRouteOwnerFixture(t)
			journal := &activeRouteJournalTest{mutate: test.change}
			handler, err := NewActiveRouteOwner(cfg, journal)
			if err != nil {
				t.Fatal(err)
			}
			response := retiredRouteOwnerRequest(t, handler, ca, cfg.ControllerURI, packet)
			row := retiredRouteOwnerResponse(t, response).Results[0]
			if row.Result != statusevidence.Unavailable || row.Value != nil {
				t.Fatalf("invalid ledger response surfaced as evidence: %+v", row)
			}
		})
	}
}

type activeRouteJournalTest struct {
	mu              sync.Mutex
	saved           map[string]routeledger.ActiveSnapshot
	mutate          func(*routeledger.ActiveSnapshot)
	controllerID    string
	captures, reads int
}

func (j *activeRouteJournalTest) CaptureActive(_ context.Context, query routeledger.ActiveQuery, snapshotID, controllerID string) (routeledger.ActiveSnapshot, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.captures++
	j.controllerID = controllerID
	if prior, ok := j.saved[snapshotID]; ok {
		if prior.Query != query {
			return routeledger.ActiveSnapshot{}, routeledger.ErrConflict
		}
		return prior, nil
	}
	measured := time.Now().UTC().Truncate(time.Microsecond)
	first := routeledger.Backend{ClusterID: "cluster", NamespaceUID: "namespace", PodUID: "current-pod"}
	second := routeledger.Backend{ClusterID: "cluster", NamespaceUID: "namespace", PodUID: "previous-pod"}
	snapshot := routeledger.ActiveSnapshot{
		Query: query, SnapshotID: snapshotID, Endpoint: "https://active.test/healthz", EdgeVersion: 7,
		ValidFrom: measured.Add(-3 * time.Second), MeasuredAt: measured,
		Destinations: []routeledger.ActiveDestination{
			activeRouteTestDestination(first, query.Generation, query.Revision, true, 0, "a"),
			activeRouteTestDestination(second, query.Generation-1, query.Revision-1, false, 3, "b"),
		},
		Probe: routeledger.RecordedHTTP{
			Claim: routeledger.Claim{Scope: query.Scope, Backend: first, EdgeVersion: 7, RequestID: "probe-1",
				Fence: routeledger.Fence{ControllerID: controllerID, Generation: query.Generation,
					Revision: query.Revision, TargetsDigest: query.TargetsDigest}},
			Outcome: routeledger.HTTPOutcome{StartedAt: measured.Add(-2 * time.Second), CompletedAt: measured.Add(-time.Second),
				Status: http.StatusOK, SandboxID: strings.Repeat("4", 64), ContainerID: strings.Repeat("5", 64)},
		},
	}
	if j.mutate != nil {
		j.mutate(&snapshot)
	}
	if j.saved == nil {
		j.saved = make(map[string]routeledger.ActiveSnapshot)
	}
	j.saved[snapshotID] = snapshot
	return snapshot, nil
}

func (j *activeRouteJournalTest) ReadActive(_ context.Context, lookups []routeledger.ActiveLookup) ([]*routeledger.ActiveSnapshot, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.reads++
	result := make([]*routeledger.ActiveSnapshot, len(lookups))
	for i, lookup := range lookups {
		if snapshot, ok := j.saved[lookup.SnapshotID]; ok && snapshot.Query == lookup.Query {
			result[i] = &snapshot
		}
	}
	return result, nil
}

func activeRouteTestDestination(backend routeledger.Backend, generation, revision int64, accepting bool, inFlight int64, image string) routeledger.ActiveDestination {
	return routeledger.ActiveDestination{
		Destination: routeledger.Destination{Backend: backend, Accepting: accepting, InFlight: inFlight},
		Instance: routeledger.RouteInstance{Backend: backend, Generation: generation, Revision: revision,
			ImageDigest: "sha256:" + strings.Repeat(image, 64), RuntimeImageDigest: "sha256:" + strings.Repeat("c", 64),
			AppliedFingerprint: "sha256:" + strings.Repeat("d", 64)},
	}
}

func activeRouteOwnerFixture(t *testing.T) (ActiveRouteOwnerConfig, wireRequest) {
	t.Helper()
	target := store.FenceTarget{Kind: "routes", TargetID: "route-west"}
	report := testReadScope(t, []store.FenceTarget{target})
	report.AssignmentGeneration, report.SpecRevision = 2, 3
	cfg := ActiveRouteOwnerConfig{Scope: routeledger.Scope{InstallationID: "test-installation", TargetID: target.TargetID,
		RouteID: "active", RouteVersion: "v1", Address: report.Address}, ComponentID: "web", Endpoint: "https://active.test/healthz",
		ReaderURI: jobReadPeer, ControllerURI: activeCollectorPeer, ControllerID: "edge-controller"}
	scope, err := newWireScope(cfg.Scope.InstallationID, report)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, wireRequest{Version: 1, RequestID: "request-1", Scope: scope, Items: []wireItem{{
		ItemID: "route-1", Kind: statusevidence.KindRoute, Target: target,
		Selector: json.RawMessage(`{"ref":{"id":"active","version":"v1"},"componentId":"web"}`),
	}}}
}
