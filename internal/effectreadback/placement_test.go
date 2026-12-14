// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const placementTestInstallation = "installation"

type placementTestRequest struct {
	Version   int                 `json:"version"`
	RequestID string              `json:"requestId"`
	Scope     wireScope           `json:"scope"`
	Items     []placementTestItem `json:"items"`
}

type placementTestItem struct {
	ItemID         string          `json:"itemId"`
	Kind           string          `json:"kind"`
	Selector       json.RawMessage `json:"selector"`
	SelectorDigest string          `json:"selectorDigest"`
}

func placementOwnerConfig(t *testing.T, ca transportTestCA, handler http.HandlerFunc) ownerhttp.Config {
	t.Helper()
	owner := ownerConfigForTest(t, ca, "placement", handler)
	return ownerhttp.Config{
		Origin: owner.Origin, PeerURI: owner.PeerURI, RootCAs: owner.RootCAs, ClientCertificate: owner.ClientCertificate,
		Path: "/unconfigured", RequestLimit: 1, ResponseLimit: 1,
	}
}

func readPlacementTestRequest(t *testing.T, r *http.Request) placementTestRequest {
	t.Helper()
	var packet placementTestRequest
	raw, err := io.ReadAll(r.Body)
	if err != nil || decodeObject(raw, &packet) != nil ||
		r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/resolve-read-targets" ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Cache-Control") != "no-store" ||
		r.Header.Get("Authorization") != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
		packet.Version != 1 || !jwsv1.ValidJTI(packet.RequestID) {
		t.Error("placement packet used an unexpected scope, HTTP shape or transport")
	}
	return packet
}

func placementRoutes(t *testing.T) (statusevidence.ReadRequest, store.FenceTarget, store.FenceTarget) {
	t.Helper()
	current := store.FenceTarget{Kind: "routes", TargetID: "current-edge"}
	retired := store.FenceTarget{Kind: "routes", TargetID: "previous-edge"}
	targets := []store.FenceTarget{retired, current}
	return statusevidence.ReadRequest{
		Scope: testReadScope(t, targets), ProtectedTargets: targets, Items: []statusevidence.ReadItem{
			{ID: "i1", Kind: statusevidence.KindRoute, ComponentID: "web", RouteID: "route-new", RouteVersion: "v2", SnapshotID: "current-snapshot"},
			{ID: "i2", Kind: statusevidence.KindRetiredRoute, RouteID: "route-old", RouteVersion: "v1", RemovedAtRevision: 7, SnapshotID: "retired-snapshot"},
		},
	}, current, retired
}

func placementTestReply(packet placementTestRequest, current, retired store.FenceTarget) placementResponse {
	reply := placementResponse{Version: packet.Version, RequestID: packet.RequestID, Scope: packet.Scope}
	for i := len(packet.Items) - 1; i >= 0; i-- {
		item, target := packet.Items[i], current
		if item.Kind == statusevidence.KindRetiredRoute {
			target = retired
		}
		reply.Results = append(reply.Results, placementSelection{ItemID: item.ItemID, SelectorDigest: item.SelectorDigest, Target: target})
	}
	return reply
}

func TestPlacementRoutesCurrentAndRetiredSelectorsToDifferentPinnedOwners(t *testing.T) {
	request, current, retired := placementRoutes(t)
	ca := newTransportTestCA(t)
	var placementCalls, currentCalls, retiredCalls atomic.Int32
	var responseMode atomic.Int32
	scope, err := newWireScope(placementTestInstallation, request.Scope)
	if err != nil {
		t.Fatal(err)
	}
	placementConfig := placementOwnerConfig(t, ca, func(w http.ResponseWriter, r *http.Request) {
		placementCalls.Add(1)
		packet := readPlacementTestRequest(t, r)
		if packet.Scope != scope || len(packet.Items) != 2 {
			t.Error("placement lost the exact scope or batch")
		}
		for _, item := range packet.Items {
			var expected string
			switch item.ItemID {
			case "i1":
				expected = `{"itemId":"i1","kind":"route","selector":{"componentId":"web","destinationSnapshotId":"current-snapshot","ref":{"id":"route-new","version":"v2"}}}`
			case "i2":
				expected = `{"itemId":"i2","kind":"retired_route","selector":{"destinationSnapshotId":"retired-snapshot","ref":{"id":"route-old","version":"v1"},"removedAtRevision":"7"}}`
			default:
				t.Error("placement received an unexpected selector ID")
			}
			digest := "sha256:" + fmt.Sprintf("%x", sha256.Sum256([]byte(expected)))
			if item.SelectorDigest != digest {
				t.Error("selector digest did not bind exact canonical input")
			}
			var want struct {
				ItemID   string
				Kind     string
				Selector json.RawMessage
			}
			var actual, expectedSelector routeSelector
			if json.Unmarshal([]byte(expected), &want) != nil || item.Kind != want.Kind ||
				decodeObject(item.Selector, &actual) != nil || decodeObject(want.Selector, &expectedSelector) != nil || actual != expectedSelector {
				t.Error("placement received an altered selector")
			}
		}
		reply := placementTestReply(packet, current, retired)
		if responseMode.Load() == 1 && len(reply.Results) == 2 {
			reply.Results[0].SelectorDigest = reply.Results[1].SelectorDigest
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	})

	effectOwner := func(id string, target store.FenceTarget, kind, snapshot, data string, calls *atomic.Int32) OwnerConfig {
		return ownerConfigForTest(t, ca, id, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			packet := readTestPacket(t, r)
			if packet.Scope != scope || len(packet.Items) != 1 || packet.Items[0].Kind != kind || packet.Items[0].Target != target {
				t.Error("read-back reached the wrong route owner or scope")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			measured := timestamp{time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)}
			reply := wireResponse{Version: packet.Version, RequestID: packet.RequestID, Scope: packet.Scope,
				Results: []wireResult{{ItemID: packet.Items[0].ItemID, Target: target, Kind: kind, Result: statusevidence.Confirmed,
					Value: &wireValue{SnapshotID: snapshot, MeasuredAt: measured, ReadAt: measured, Data: json.RawMessage(data)}}}}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(reply)
		})
	}
	currentOwner := effectOwner("current", current, statusevidence.KindRoute, "current-snapshot",
		`{"ref":{"id":"route-new","version":"v2"},"componentId":"web","endpoint":"https://web.example.org/","edgeConfigVersion":"edge-2","installedFence":{"generation":"5","revision":"9"},"destinations":[]}`,
		&currentCalls)
	retiredOwner := effectOwner("retired", retired, statusevidence.KindRetiredRoute, "retired-snapshot",
		`{"ref":{"id":"route-old","version":"v1"},"removedAtRevision":"7","edgeConfigVersion":"edge-1","installedFence":{"generation":"5","revision":"9"},"destinations":[]}`,
		&retiredCalls)

	resolve, err := NewPlacement(placementTestInstallation, placementConfig)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(Config{InstallationID: placementTestInstallation, Owners: []OwnerConfig{currentOwner, retiredOwner},
		Targets: []TargetBinding{{current, currentOwner.ID}, {retired, retiredOwner.ID}}}, resolve)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || len(result.Items) != 2 || result.Items[0].Target != current || result.Items[1].Target != retired ||
		result.Items[0].Route == nil || result.Items[1].Route == nil || result.Items[1].Route.RemovedAtRevision != 7 ||
		placementCalls.Load() != 1 || currentCalls.Load() != 1 || retiredCalls.Load() != 1 {
		t.Fatalf("read-back did not confirm both exact owner lookups: %v", err)
	}
	responseMode.Store(1)
	if result, err := client.ReadStatusEvidence(t.Context(), request); err == nil || result.Items != nil ||
		placementCalls.Load() != 2 || currentCalls.Load() != 1 || retiredCalls.Load() != 1 {
		t.Fatalf("altered retired selector binding reached an effect owner or returned evidence: %v", err)
	}
}

func TestPlacementRejectsUnboundOrPartialReplies(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*placementResponse)
		raw    func(string) string
	}{
		{name: "different revision", change: func(r *placementResponse) { r.Scope.SpecRevision-- }},
		{name: "different generation", change: func(r *placementResponse) { r.Scope.AssignmentGeneration++ }},
		{name: "different protected digest", change: func(r *placementResponse) { r.Scope.ProtectedTargetsDigest = "sha256:" + strings.Repeat("a", 64) }},
		{name: "different request ID", change: func(r *placementResponse) { r.RequestID = "00000000-0000-4000-8000-000000000001" }},
		{name: "wrong kind in pinned plan", change: func(r *placementResponse) {
			r.Results[0].Target = store.FenceTarget{Kind: "jobs", TargetID: "pinned-job"}
		}},
		{name: "same kind outside pinned plan", change: func(r *placementResponse) { r.Results[0].Target.TargetID = "other-routes-owner" }},
		{name: "missing result", change: func(r *placementResponse) { r.Results = r.Results[:1] }},
		{name: "unknown result", change: func(r *placementResponse) { r.Results[0].ItemID = "unrequested" }},
		{name: "duplicate result", change: func(r *placementResponse) { r.Results[0] = r.Results[1] }},
		{name: "missing digest", raw: func(s string) string {
			return strings.Replace(s, `"selectorDigest":"sha256:`, `"unexpectedDigest":"sha256:`, 1)
		}},
		{name: "duplicate nested field", raw: func(s string) string {
			return strings.Replace(s, `"kind":"routes"`, `"kind":"routes","kind":"routes"`, 1)
		}},
		{name: "null nested field", raw: func(s string) string {
			return strings.Replace(s, `"kind":"routes"`, `"kind":null`, 1)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, current, retired := placementRoutes(t)
			request.ProtectedTargets = append(request.ProtectedTargets, store.FenceTarget{Kind: "jobs", TargetID: "pinned-job"})
			request.Scope = testReadScope(t, request.ProtectedTargets)
			var calls atomic.Int32
			config := placementOwnerConfig(t, newTransportTestCA(t), func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				packet := readPlacementTestRequest(t, r)
				if len(packet.Items) != 2 {
					t.Error("expected two placement selectors")
					return
				}
				reply := placementTestReply(packet, current, retired)
				if test.change != nil {
					test.change(&reply)
				}
				raw, err := json.Marshal(reply)
				if err != nil {
					t.Error("could not marshal fixture reply")
				}
				payload := string(raw)
				if test.raw != nil {
					payload = test.raw(payload)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, payload)
			})
			resolver, err := NewPlacement(placementTestInstallation, config)
			if err != nil {
				t.Fatal(err)
			}
			if selected, err := resolver.ResolveReadTargets(t.Context(), request); err == nil || selected != nil || calls.Load() != 1 {
				t.Fatalf("malformed response produced a usable or replayed result: %v, calls %d", err, calls.Load())
			}
		})
	}
}

func TestPlacementRejectsInvalidInventoryBoundsAndPeerBeforeHTTP(t *testing.T) {
	request, _, _ := placementRoutes(t)
	var calls atomic.Int32
	config := placementOwnerConfig(t, newTransportTestCA(t), func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	})
	resolver, err := NewPlacement(placementTestInstallation, config)
	if err != nil {
		t.Fatal(err)
	}
	changedDigest := request
	changedDigest.Scope.ProtectedTargetsDigest = "sha256:" + strings.Repeat("c", 64)
	repeated := request
	repeated.Items = []statusevidence.ReadItem{request.Items[0], request.Items[0]}
	oversized := request
	oversized.Items = make([]statusevidence.ReadItem, maxBatchItems+1)
	for i := range oversized.Items {
		oversized.Items[i] = request.Items[0]
		oversized.Items[i].ID = "i" + strconv.Itoa(i)
	}
	for _, invalid := range []statusevidence.ReadRequest{changedDigest, repeated, oversized} {
		if selected, err := resolver.ResolveReadTargets(t.Context(), invalid); err == nil || selected != nil {
			t.Errorf("invalid placement input unexpectedly succeeded: %v", err)
		}
	}
	empty := request
	empty.Items = nil
	if selected, err := resolver.ResolveReadTargets(t.Context(), empty); err != nil || len(selected) != 0 {
		t.Errorf("valid empty batch: %v", err)
	}
	peer := config
	peer.PeerURI += "-elsewhere"
	wrongPeer, err := NewPlacement(placementTestInstallation, peer)
	if err != nil {
		t.Fatal(err)
	}
	if selected, err := wrongPeer.ResolveReadTargets(t.Context(), request); err == nil || selected != nil || calls.Load() != 0 {
		t.Fatalf("untrusted peer or invalid request reached HTTP: %v, calls %d", err, calls.Load())
	}
	config.Timeout = 3*time.Second + time.Nanosecond
	if _, err := NewPlacement(placementTestInstallation, config); err == nil {
		t.Fatal("invalid placement timeout was accepted")
	}
}
