// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const retiredCollectorPeer = "spiffe://d6.test/controller/edge"

func TestRetiredRouteOwnerCapturesAndReadsExactSnapshot(t *testing.T) {
	cfg, packet := retiredRouteOwnerFixture(t)
	journal := &retiredRouteJournalTest{
		saved: make(map[string]routeledger.RetiredSnapshot),
		destinations: []routeledger.Destination{{
			Backend:  routeledger.Backend{ClusterID: "cluster", NamespaceUID: "namespace-uid", PodUID: "pod-uid"},
			InFlight: 1,
		}},
	}
	handler, err := NewRetiredRouteOwner(cfg, journal)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	capture := retiredRouteOwnerResponse(t, retiredRouteOwnerRequest(t, handler, ca, cfg.ControllerURI, packet))
	retry := retiredRouteOwnerResponse(t, retiredRouteOwnerRequest(t, handler, ca, cfg.ControllerURI, packet))
	first, repeat := capture.Results[0], retry.Results[0]
	if first.Result != statusevidence.Confirmed || repeat.Result != statusevidence.Confirmed ||
		first.Value == nil || repeat.Value == nil ||
		first.Value.SnapshotID != repeat.Value.SnapshotID || !first.Value.MeasuredAt.Equal(repeat.Value.MeasuredAt.Time) ||
		first.Value.ReadAt.Before(first.Value.MeasuredAt.Time) || first.Value.ValidFrom != nil || first.Value.ValidThrough != nil ||
		!strings.HasPrefix(first.Value.SnapshotID, "rs-") || journal.controllerID != cfg.ControllerID {
		t.Fatalf("collection was not bound to a stable point snapshot: %+v, %+v", first, repeat)
	}
	item := statusevidence.ReadItem{RouteID: cfg.Scope.RouteID, RouteVersion: cfg.Scope.RouteVersion, RemovedAtRevision: 2}
	var evidence statusevidence.ReadEvidence
	if err := decodeRetiredRoute(first.Value.Data, item, &evidence); err != nil {
		t.Fatal(err)
	}
	route := evidence.Route
	if route.EdgeConfigVersion != "edge-7" || route.InstalledFence == nil ||
		route.InstalledFence.Generation != int64(packet.Scope.AssignmentGeneration) ||
		route.InstalledFence.Revision != int64(packet.Scope.SpecRevision) ||
		len(route.Destinations) != 1 || route.Destinations[0].Backend != journal.destinations[0].Backend ||
		route.Destinations[0].Instance != nil || route.Destinations[0].InFlight != 1 || route.Destinations[0].Accepting {
		t.Fatalf("invalid route evidence: %+v", route)
	}
	packet.Items[0].Selector = routeSelector{Ref: selectorRef{ID: cfg.Scope.RouteID, Version: cfg.Scope.RouteVersion},
		RemovedAtRevision: 2, SnapshotID: first.Value.SnapshotID}
	conflict := packet.Items[0]
	conflict.ItemID = "different-episode"
	conflict.Selector = routeSelector{Ref: selectorRef{ID: cfg.Scope.RouteID, Version: cfg.Scope.RouteVersion},
		RemovedAtRevision: 3, SnapshotID: first.Value.SnapshotID}
	packet.Items = append(packet.Items, conflict)
	read := retiredRouteOwnerResponse(t, retiredRouteOwnerRequest(t, handler, ca, cfg.ReaderURI, packet))
	if len(read.Results) != 2 || read.Results[0].Result != statusevidence.Confirmed || read.Results[0].Value == nil ||
		!bytes.Equal(read.Results[0].Value.Data, first.Value.Data) || read.Results[1].Result != statusevidence.MissingOrMismatch ||
		read.Results[1].Value != nil || journal.reads != 1 || journal.captures != 2 {
		t.Fatalf("exact read did not match the journal snapshot: %+v", read.Results)
	}
}

func TestRetiredRouteOwnerRejectsForeignProfilesBeforeStoreCalls(t *testing.T) {
	ca := newTransportTestCA(t)
	for _, test := range []struct {
		name   string
		peer   string
		change func(*wireRequest)
		status int
	}{
		{"unrecognized URI", "spiffe://d6.test/controller/other", nil, http.StatusForbidden},
		{"reader cannot collect", jobReadPeer, nil, http.StatusBadRequest},
		{"foreign installation", retiredCollectorPeer, func(p *wireRequest) { p.Scope.InstallationID = "other" }, http.StatusForbidden},
		{"foreign environment", retiredCollectorPeer, func(p *wireRequest) {
			p.Scope.Address.EnvironmentID = "ien-00000000000000002"
		}, http.StatusForbidden},
		{"foreign target", retiredCollectorPeer, func(p *wireRequest) { p.Items[0].Target.TargetID = "other" }, http.StatusForbidden},
		{"foreign version", retiredCollectorPeer, func(p *wireRequest) {
			p.Items[0].Selector = json.RawMessage(`{"ref":{"id":"former","version":"v2"},"removedAtRevision":"2"}`)
		}, http.StatusForbidden},
		{"explicit empty collection ID", retiredCollectorPeer, func(p *wireRequest) {
			p.Items[0].Selector = json.RawMessage(`{"ref":{"id":"former","version":"v1"},"removedAtRevision":"2","destinationSnapshotId":""}`)
		}, http.StatusBadRequest},
		{"component specified", retiredCollectorPeer, func(p *wireRequest) {
			p.Items[0].Selector = json.RawMessage(`{"ref":{"id":"former","version":"v1"},"removedAtRevision":"2","componentId":""}`)
		}, http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, packet := retiredRouteOwnerFixture(t)
			journal := new(retiredRouteJournalTest)
			handler, err := NewRetiredRouteOwner(cfg, journal)
			if err != nil {
				t.Fatal(err)
			}
			if test.change != nil {
				test.change(&packet)
			}
			response := retiredRouteOwnerRequest(t, handler, ca, test.peer, packet)
			if response.Code != test.status || journal.captures != 0 || journal.reads != 0 {
				t.Fatalf("HTTP %d, store calls (%d capture, %d read)", response.Code, journal.captures, journal.reads)
			}
		})
	}
}

func TestRetiredRouteOwnerReportsCaptureOutcomes(t *testing.T) {
	ca := newTransportTestCA(t)
	for _, test := range []struct {
		err    error
		status int
	}{
		{routeledger.ErrStale, http.StatusOK},
		{routeledger.ErrConflict, http.StatusOK},
		{routeledger.ErrUnavailable, http.StatusServiceUnavailable},
	} {
		t.Run(test.err.Error(), func(t *testing.T) {
			cfg, packet := retiredRouteOwnerFixture(t)
			journal := &retiredRouteJournalTest{captureErr: test.err}
			handler, err := NewRetiredRouteOwner(cfg, journal)
			if err != nil {
				t.Fatal(err)
			}
			response := retiredRouteOwnerRequest(t, handler, ca, cfg.ControllerURI, packet)
			if response.Code != test.status || journal.captures != 1 {
				t.Fatalf("HTTP %d, captures %d", response.Code, journal.captures)
			}
			if test.status == http.StatusOK {
				row := retiredRouteOwnerResponse(t, response).Results[0]
				if row.Result != statusevidence.Unavailable || row.Value != nil {
					t.Fatalf("unavailable capture returned a value: %+v", row)
				}
			}
		})
	}
}

type retiredRouteJournalTest struct {
	saved           map[string]routeledger.RetiredSnapshot
	destinations    []routeledger.Destination
	captureErr      error
	controllerID    string
	captures, reads int
}

func (j *retiredRouteJournalTest) CaptureRetired(_ context.Context, query routeledger.RetiredQuery,
	snapshotID, controllerID string) (routeledger.RetiredSnapshot, error) {
	j.captures++
	j.controllerID = controllerID
	if j.captureErr != nil {
		return routeledger.RetiredSnapshot{}, j.captureErr
	}
	if prior, ok := j.saved[snapshotID]; ok {
		if prior.Query != query {
			return routeledger.RetiredSnapshot{}, routeledger.ErrConflict
		}
		return prior, nil
	}
	snapshot := routeledger.RetiredSnapshot{Query: query, SnapshotID: snapshotID, EdgeVersion: 7,
		Destinations: j.destinations, MeasuredAt: time.Now().UTC()}
	j.saved[snapshotID] = snapshot
	return snapshot, nil
}

func (j *retiredRouteJournalTest) ReadRetired(_ context.Context,
	lookups []routeledger.RetiredLookup) ([]*routeledger.RetiredSnapshot, error) {
	j.reads++
	result := make([]*routeledger.RetiredSnapshot, len(lookups))
	for i, lookup := range lookups {
		if snapshot, ok := j.saved[lookup.SnapshotID]; ok && snapshot.Query == lookup.Query {
			result[i] = &snapshot
		}
	}
	return result, nil
}

func retiredRouteOwnerFixture(t *testing.T) (RetiredRouteOwnerConfig, wireRequest) {
	t.Helper()
	target := store.FenceTarget{Kind: "routes", TargetID: "route-west"}
	report := testReadScope(t, []store.FenceTarget{target})
	cfg := RetiredRouteOwnerConfig{Scope: routeledger.Scope{InstallationID: "test-installation", TargetID: target.TargetID,
		RouteID: "former", RouteVersion: "v1", Address: report.Address},
		ReaderURI: jobReadPeer, ControllerURI: retiredCollectorPeer, ControllerID: "edge-controller"}
	scope, err := newWireScope(cfg.Scope.InstallationID, report)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, wireRequest{Version: 1, RequestID: "request-1", Scope: scope, Items: []wireItem{{
		ItemID: "retired-route-1", Kind: statusevidence.KindRetiredRoute, Target: target,
		Selector: json.RawMessage(`{"ref":{"id":"former","version":"v1"},"removedAtRevision":"2"}`),
	}}}
}

func retiredRouteOwnerRequest(t *testing.T, handler http.Handler, ca transportTestCA, peer string,
	packet wireRequest) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, workloadReadbackPath, bytes.NewReader(workloadTestBody(t, packet)))
	request.Header.Set("Content-Type", "application/json")
	request.TLS = workloadTestVerifiedPeer(t, ca, peer)
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, request)
	return res
}

func retiredRouteOwnerResponse(t *testing.T, res *httptest.ResponseRecorder) wireResponse {
	t.Helper()
	var response wireResponse
	if res.Code != http.StatusOK || decodeObject(res.Body.Bytes(), &response) != nil || len(response.Results) == 0 {
		t.Fatalf("HTTP %d, invalid readback response %s", res.Code, res.Body.String())
	}
	return response
}
