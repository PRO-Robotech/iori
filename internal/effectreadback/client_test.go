// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

type testTargetResolver func(context.Context, statusevidence.ReadRequest) ([]TargetSelection, error)

func (resolve testTargetResolver) ResolveReadTargets(ctx context.Context, request statusevidence.ReadRequest) ([]TargetSelection, error) {
	return resolve(ctx, request)
}

func ownerConfigForTest(t *testing.T, ca transportTestCA, id string, handler http.HandlerFunc) OwnerConfig {
	t.Helper()
	uri := "spiffe://d6.test/owner/" + id
	origin := startTransportTestOwner(t, &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", uri)},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: ca.pool,
	}, handler)
	return OwnerConfig{ID: id, Origin: origin, PeerURI: uri, RootCAs: ca.pool,
		ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", "spiffe://d6.test/reader/iori")}
}

func testReadScope(t *testing.T, targets []store.FenceTarget) statusevidence.Scope {
	t.Helper()
	_, hash, ok := store.CanonicalFenceTargets(targets)
	if !ok {
		t.Fatal("invalid test inventory")
	}
	return statusevidence.Scope{
		Address: store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001",
			EnvironmentID: "ien-00000000000000001"}, AssignmentGeneration: 5, SpecRevision: 9, ProtectedTargetsDigest: hash,
	}
}

func readTestPacket(t *testing.T, r *http.Request) wireRequest {
	t.Helper()
	return readTestPacketAt(t, r, workloadReadbackPath)
}

func readTestPacketAt(t *testing.T, r *http.Request, path string) wireRequest {
	t.Helper()
	var request wireRequest
	if r.Method != http.MethodPost || r.URL.RequestURI() != path || r.Header.Get("Content-Type") != "application/json" ||
		r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || json.NewDecoder(r.Body).Decode(&request) != nil || request.Version != 1 {
		t.Error("invalid readback packet")
	}
	return request
}

func negativeResponse(request wireRequest) wireResponse {
	response := wireResponse{Version: request.Version, RequestID: request.RequestID, Scope: request.Scope}
	for i := len(request.Items) - 1; i >= 0; i-- {
		item := request.Items[i]
		response.Results = append(response.Results, wireResult{
			ItemID: item.ItemID, Target: item.Target, Kind: item.Kind, Result: statusevidence.MissingOrMismatch,
		})
	}
	return response
}

func TestReadBackUsesScopedSelectionAndBatchesByOwner(t *testing.T) {
	predecessor := store.FenceTarget{Kind: "workloads", TargetID: "previous-workload-owner"}
	workload := store.FenceTarget{Kind: "workloads", TargetID: "actual-workload-owner"}
	job := store.FenceTarget{Kind: "jobs", TargetID: "actual-job-ledger"}
	retired := store.FenceTarget{Kind: "routes", TargetID: "retained-edge-zone"}
	targets := []store.FenceTarget{predecessor, workload, job, retired}
	scope := testReadScope(t, targets)
	request := statusevidence.ReadRequest{Scope: scope, ProtectedTargets: targets, Items: []statusevidence.ReadItem{
		{ID: "i1", Kind: "instances", ComponentID: "web", InstanceIDs: []string{"pod-a"}, ObservedAt: time.Now().UTC()},
		{ID: "i2", Kind: "retired_route", RouteID: "route-vip", RouteVersion: "retired.v2", RemovedAtRevision: 7, SnapshotID: "route-observation"},
		{ID: "i3", Kind: "job", ComponentID: "migrate", RunKey: "survives~handoff", RunDefinitionDigest: payloadTestImage, ExecutionEvidenceRef: "older-job-evidence"},
	}}
	ca := newTransportTestCA(t)
	var oldCalls, actualCalls, routeCalls atomic.Int32
	previousOwner := ownerConfigForTest(t, ca, "previous", func(w http.ResponseWriter, _ *http.Request) {
		oldCalls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	actualOwner := ownerConfigForTest(t, ca, "actual", func(w http.ResponseWriter, r *http.Request) {
		actualCalls.Add(1)
		packet := readTestPacket(t, r)
		if packet.Scope.AssignmentGeneration != 5 || packet.Scope.SpecRevision != 9 ||
			packet.Scope.InstallationID != "installation" || packet.Scope.ProtectedTargetsDigest != scope.ProtectedTargetsDigest ||
			len(packet.Items) != 2 || packet.Items[0].Target != workload || packet.Items[1].Target != job {
			t.Error("workload and stable Job were sent outside their exact scope")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(negativeResponse(packet))
	})
	edgeOwner := ownerConfigForTest(t, ca, "edge", func(w http.ResponseWriter, r *http.Request) {
		routeCalls.Add(1)
		packet := readTestPacket(t, r)
		if len(packet.Items) != 1 || packet.Items[0].Target != retired {
			t.Error("wrong owner received a retired route")
		} else {
			selectRoute, _ := json.Marshal(packet.Items[0].Selector)
			if string(selectRoute) != `{"destinationSnapshotId":"route-observation","ref":{"id":"route-vip","version":"retired.v2"},"removedAtRevision":"7"}` {
				t.Errorf("wrong retirement selector: %s", selectRoute)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(negativeResponse(packet))
	})
	var invalid atomic.Bool
	resolver := testTargetResolver(func(_ context.Context, got statusevidence.ReadRequest) ([]TargetSelection, error) {
		if got.Scope != scope || len(got.Items) != len(request.Items) {
			t.Error("resolver lost exact read-back scope")
		}
		if invalid.Load() {
			return []TargetSelection{
				{ItemID: "i1", Target: workload}, {ItemID: "i2", Target: retired},
				{ItemID: "i3", Target: store.FenceTarget{Kind: "jobs", TargetID: "other"}},
			}, nil
		}
		return []TargetSelection{{ItemID: "i1", Target: workload}, {ItemID: "i2", Target: retired}, {ItemID: "i3", Target: job}}, nil
	})
	client, err := New(Config{InstallationID: "installation", Owners: []OwnerConfig{previousOwner, actualOwner, edgeOwner},
		Targets: []TargetBinding{{predecessor, "previous"}, {workload, "actual"}, {job, "actual"}, {retired, "edge"}}}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || result.Scope != scope || len(result.Items) != 3 || result.Items[0].Target != workload ||
		result.Items[1].Target != retired || result.Items[2].Target != job || oldCalls.Load() != 0 || actualCalls.Load() != 1 || routeCalls.Load() != 1 {
		t.Fatalf("unexpected owner evidence %+v (%v), calls %d/%d/%d", result, err, oldCalls.Load(), actualCalls.Load(), routeCalls.Load())
	}
	invalid.Store(true)
	if result, err = client.ReadStatusEvidence(t.Context(), request); err == nil || result.Items != nil ||
		actualCalls.Load() != 1 || routeCalls.Load() != 1 || oldCalls.Load() != 0 {
		t.Fatalf("unresolved selection reached the network or yielded partial facts: %+v (%v)", result, err)
	}
	tampered := request
	tampered.Scope.ProtectedTargetsDigest = "sha256:" + strings.Repeat("f", 64)
	if result, err = client.ReadStatusEvidence(t.Context(), tampered); err == nil || result.Items != nil || actualCalls.Load() != 1 {
		t.Fatalf("unbound inventory digest was accepted: %+v (%v)", result, err)
	}
}

func TestReadBackUsesRouteRetirementOverrideOnlyForRetiredRoute(t *testing.T) {
	target := store.FenceTarget{Kind: "routes", TargetID: "managed-edge"}
	targets := []store.FenceTarget{target}
	request := statusevidence.ReadRequest{Scope: testReadScope(t, targets), ProtectedTargets: targets, Items: []statusevidence.ReadItem{
		{ID: "active", Kind: statusevidence.KindRoute, ComponentID: "web", RouteID: "current", RouteVersion: "v1", SnapshotID: "active-snapshot"},
		{ID: "retired", Kind: statusevidence.KindRetiredRoute, RouteID: "former", RouteVersion: "v1", RemovedAtRevision: 7, SnapshotID: "retired-snapshot"},
	}}
	ca := newTransportTestCA(t)
	var activeCalls, retiredCalls atomic.Int32
	newOwner := func(id, kind string, calls *atomic.Int32) OwnerConfig {
		return ownerConfigForTest(t, ca, id, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			packet := readTestPacket(t, r)
			if len(packet.Items) != 1 || packet.Items[0].Kind != kind || packet.Items[0].Target != target {
				t.Errorf("owner %s received unexpected route evidence: %+v", id, packet.Items)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(negativeResponse(packet))
		})
	}
	active := newOwner("active", statusevidence.KindRoute, &activeCalls)
	retired := newOwner("retired", statusevidence.KindRetiredRoute, &retiredCalls)
	resolver := testTargetResolver(func(context.Context, statusevidence.ReadRequest) ([]TargetSelection, error) {
		return []TargetSelection{{ItemID: "active", Target: target}, {ItemID: "retired", Target: target}}, nil
	})
	client, err := New(Config{
		InstallationID: "installation", Owners: []OwnerConfig{active, retired},
		Targets: []TargetBinding{{target, active.ID}}, RetirementTargets: []TargetBinding{{target, retired.ID}},
	}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || result.Scope != request.Scope || len(result.Items) != 2 || result.Items[0].ID != "active" ||
		result.Items[1].ID != "retired" || activeCalls.Load() != 1 || retiredCalls.Load() != 1 {
		t.Fatalf("active and retired route reads did not reach their bound owners: %+v (%v), calls %d/%d",
			result, err, activeCalls.Load(), retiredCalls.Load())
	}
}

func TestReadBackRejectsWrongEchoAndSplitsOnlyOversizedBatches(t *testing.T) {
	target := store.FenceTarget{Kind: "workloads", TargetID: "owner-target"}
	other := store.FenceTarget{Kind: "workloads", TargetID: "other-in-plan-target"}
	targets := []store.FenceTarget{target, other}
	request := statusevidence.ReadRequest{Scope: testReadScope(t, targets), ProtectedTargets: targets, Items: []statusevidence.ReadItem{
		{ID: "i1", Kind: "instances", ComponentID: "first", InstanceIDs: []string{"pod-a"}, ObservedAt: time.Now().UTC()},
		{ID: "i2", Kind: "instances", ComponentID: "second", InstanceIDs: []string{"pod-b"}, ObservedAt: time.Now().UTC()},
	}}
	ca := newTransportTestCA(t)
	var mode atomic.Int32
	ids := make(chan string, 16)
	owner := ownerConfigForTest(t, ca, "owner", func(w http.ResponseWriter, r *http.Request) {
		packet := readTestPacket(t, r)
		ids <- packet.RequestID
		w.Header().Set("Content-Type", "application/json")
		reply := negativeResponse(packet)
		switch mode.Load() {
		case 1:
			reply.Results[0].Target = other
		case 2:
			reply.Scope.Address.ProjectID = "other-project"
		case 3:
			reply.Results[0].Value = &wireValue{Data: json.RawMessage(`{}`), MeasuredAt: timestamp{time.Now()}, ReadAt: timestamp{time.Now()}}
		case 4:
			if len(packet.Items) > 1 {
				w.Header().Set("Content-Length", strconv.Itoa(maxOwnerBodyBytes+1))
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		_ = json.NewEncoder(w).Encode(reply)
	})
	resolver := testTargetResolver(func(context.Context, statusevidence.ReadRequest) ([]TargetSelection, error) {
		return []TargetSelection{{ItemID: "i1", Target: target}, {ItemID: "i2", Target: target}}, nil
	})
	client, err := New(Config{InstallationID: "installation", Owners: []OwnerConfig{owner},
		Targets: []TargetBinding{{target, "owner"}, {other, "owner"}}}, resolver)
	if err != nil {
		t.Fatal(err)
	}
	for bad := int32(1); bad <= 3; bad++ {
		mode.Store(bad)
		result, err := client.ReadStatusEvidence(t.Context(), request)
		if err == nil || result.Items != nil || len(ids) != 1 {
			t.Fatalf("malformed echo %d yielded partial facts or extra reads: %+v (%v)", bad, result, err)
		}
		<-ids
	}
	mode.Store(4)
	result, err := client.ReadStatusEvidence(t.Context(), request)
	if err != nil || len(result.Items) != 2 || len(ids) != 3 {
		t.Fatalf("oversized packet did not split into exact halves: %+v (%v) calls=%d", result, err, len(ids))
	}
	first, left, right := <-ids, <-ids, <-ids
	if first == "" || left == "" || right == "" || first == left || first == right || left == right {
		t.Fatal("split requests reused a correlation ID")
	}
}
