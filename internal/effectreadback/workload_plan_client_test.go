// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const testPlanDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestWorkloadPlanReadPinsScopeAndOwner(t *testing.T) {
	query, target := workloadPlanTestQuery(t)
	config := workloadPlanTestConfig(t, query, target, nil, nil)
	client, err := NewWorkloadPlanClient(config)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := client.ReadWorkloadPlan(t.Context(), query)
	if err != nil || plan == nil || plan.Scope != query.Scope || plan.Target != target || plan.ComponentID != query.ComponentID ||
		plan.ProfileID != query.ProfileID || plan.ServiceAccountUID != "sa-uid" || plan.VaultAudience != "urn:iori:staging" ||
		plan.ProfileDigest != testPlanDigest || len(plan.Bindings) != 2 || len(plan.Render) != 2 ||
		plan.Render[0].VaultDataPath != "iori/data/account/project/environment/secret/item/2" ||
		plan.Render[0].VaultKVVersion != 1 || plan.Render[1].VaultKVVersion != 17 ||
		!plan.MeasuredAt.Before(plan.ReadAt) {
		t.Fatalf("unexpected owner profile or read outcome: %v", err)
	}

	query.ProfileID = ""
	config = workloadPlanTestConfig(t, query, target, func(reply *wireResponse, _ *workloadPlanData) {
		// The owner clock need not line up exactly with the caller's clock.
		value := reply.Results[0].Value
		value.MeasuredAt.Time = value.MeasuredAt.Add(2 * time.Minute)
		value.ReadAt.Time = value.ReadAt.Add(2 * time.Minute)
	}, nil)
	client, err = NewWorkloadPlanClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if plan, err := client.ReadWorkloadPlan(t.Context(), query); err != nil || plan == nil || plan.ProfileID != "profile-1" {
		t.Fatalf("owner could not select the current profile: %v", err)
	}
}

func TestWorkloadPlanReadReturnsDirectDelivery(t *testing.T) {
	query, target := workloadPlanTestQuery(t)
	want := DirectDeliveryPlan{
		ConfigMap: "workload.delivery", MaterialDigest: testPlanDigest, SubjectTokenAudience: "urn:kaname:exchange",
	}
	config := workloadPlanTestConfig(t, query, target, func(_ *wireResponse, data *workloadPlanData) {
		data.VaultAuthMount, data.VaultRole = "", ""
		data.DirectDelivery = &want
	}, nil)
	client, err := NewWorkloadPlanClient(config)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := client.ReadWorkloadPlan(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	if plan == nil || plan.DirectDelivery == nil || *plan.DirectDelivery != want ||
		plan.VaultAuthMount != "" || plan.VaultRole != "" || plan.VaultAudience != "urn:iori:staging" ||
		len(plan.Bindings) != 2 || len(plan.Render) != 2 || plan.Render[0].VaultKVVersion != 1 || plan.Render[1].VaultKVVersion != 17 {
		t.Fatalf("readback changed approved direct delivery: %+v", plan)
	}
}

func TestWorkloadPlanReadRejectsIncompleteOrForeignEvidence(t *testing.T) {
	query, target := workloadPlanTestQuery(t)
	tests := []struct {
		name string
		edit func(*wireResponse, *workloadPlanData)
		want error
	}{
		{"wrong account", func(reply *wireResponse, _ *workloadPlanData) { reply.Scope.Address.AccountID = "other" }, errMalformedEvidence},
		{"old generation", func(reply *wireResponse, _ *workloadPlanData) { reply.Scope.AssignmentGeneration-- }, errMalformedEvidence},
		{"foreign request", func(reply *wireResponse, _ *workloadPlanData) { reply.RequestID = "another" }, errMalformedEvidence},
		{"previous target in plan", func(reply *wireResponse, _ *workloadPlanData) {
			reply.Results[0].Target.TargetID = "previous-workloads"
		}, errMalformedEvidence},
		{"foreign profile", func(_ *wireResponse, data *workloadPlanData) { data.ProfileID = "profile-2" }, errMalformedEvidence},
		{"missing UID", func(_ *wireResponse, data *workloadPlanData) { data.ServiceAccountUID = "" }, errMalformedEvidence},
		{"missing role", func(_ *wireResponse, data *workloadPlanData) { data.VaultRole = "" }, errMalformedEvidence},
		{"missing digest", func(_ *wireResponse, data *workloadPlanData) { data.LaunchPlanDigest = "" }, errMalformedEvidence},
		{"missing bindings", func(_ *wireResponse, data *workloadPlanData) { data.Bindings = nil }, errMalformedEvidence},
		{"incomplete render", func(_ *wireResponse, data *workloadPlanData) { data.Render = data.Render[:1] }, errMalformedEvidence},
		{"duplicate file", func(_ *wireResponse, data *workloadPlanData) { data.Render[1].FileName = data.Render[0].FileName }, errMalformedEvidence},
		{"duplicate slot", func(_ *wireResponse, data *workloadPlanData) { data.Render[1] = data.Render[0] }, errMalformedEvidence},
		{"different environment slot", func(_ *wireResponse, data *workloadPlanData) { data.Render[0].EnvName = "OTHER" }, errMalformedEvidence},
		{"path traversal", func(_ *wireResponse, data *workloadPlanData) { data.Render[0].VaultDataPath = "iori/data/../item" }, errMalformedEvidence},
		{"auth endpoint as data path", func(_ *wireResponse, data *workloadPlanData) { data.Render[0].VaultDataPath = "auth/staging/login" }, errMalformedEvidence},
		{"unpinned managed version", func(_ *wireResponse, data *workloadPlanData) { data.Render[0].VaultKVVersion = 0 }, errMalformedEvidence},
		{"noninitial managed version", func(_ *wireResponse, data *workloadPlanData) { data.Render[0].VaultKVVersion = 2 }, errMalformedEvidence},
		{"missing database binding digest", func(_ *wireResponse, data *workloadPlanData) { data.Render[1].DatabaseBindingDigest = "" }, errMalformedEvidence},
		{"invalid database binding digest", func(_ *wireResponse, data *workloadPlanData) { data.Render[1].DatabaseBindingDigest = "SHA256:other" }, errMalformedEvidence},
		{"digest on a managed binding", func(_ *wireResponse, data *workloadPlanData) { data.Render[0].DatabaseBindingDigest = testPlanDigest }, errMalformedEvidence},
		{"unpinned database version", func(_ *wireResponse, data *workloadPlanData) { data.Render[1].VaultKVVersion = 0 }, errMalformedEvidence},
		{"file traversal", func(_ *wireResponse, data *workloadPlanData) { data.Render[0].FileName = "../other" }, errMalformedEvidence},
		{"reserved marker", func(_ *wireResponse, data *workloadPlanData) { data.Render[0].Key = "_iori_operation_1" }, errMalformedEvidence},
		{"read before measurement", func(reply *wireResponse, _ *workloadPlanData) {
			value := reply.Results[0].Value
			value.ReadAt.Time = value.MeasuredAt.Add(-time.Second)
		}, errMalformedEvidence},
		{"observation interval", func(reply *wireResponse, _ *workloadPlanData) {
			value := reply.Results[0].Value
			value.ValidFrom, value.ValidThrough = &value.MeasuredAt, &value.MeasuredAt
		}, errMalformedEvidence},
		{"unavailable with profile", func(reply *wireResponse, _ *workloadPlanData) { reply.Results[0].Result = statusevidence.Unavailable }, errMalformedEvidence},
		{"unavailable", func(reply *wireResponse, _ *workloadPlanData) {
			reply.Results[0].Result, reply.Results[0].Value = statusevidence.Unavailable, nil
		}, errOwnerUnavailable},
		{"missing", func(reply *wireResponse, _ *workloadPlanData) {
			reply.Results[0].Result, reply.Results[0].Value = statusevidence.MissingOrMismatch, nil
		}, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, err := NewWorkloadPlanClient(workloadPlanTestConfig(t, query, target, test.edit, nil))
			if err != nil {
				t.Fatal(err)
			}
			if plan, err := client.ReadWorkloadPlan(t.Context(), query); plan != nil || !errors.Is(err, test.want) {
				t.Fatalf("expected no plan and error %v, received error %v", test.want, err)
			}
		})
	}
}

func TestWorkloadPlanReadRequiresProtectedInventoryAndPinnedPeer(t *testing.T) {
	query, target := workloadPlanTestQuery(t)
	var calls atomic.Int32
	config := workloadPlanTestConfig(t, query, target, nil, &calls)
	client, err := NewWorkloadPlanClient(config)
	if err != nil {
		t.Fatal(err)
	}
	wrong := query
	wrong.Scope.ProtectedTargetsDigest = testPlanDigest
	if _, err := client.ReadWorkloadPlan(t.Context(), wrong); !errors.Is(err, errUnresolvedTarget) {
		t.Fatalf("accepted a mismatched protected digest: %v", err)
	}
	wrong.ProtectedTargets = query.ProtectedTargets[1:]
	wrong.Scope = testReadScope(t, wrong.ProtectedTargets)
	if _, err := client.ReadWorkloadPlan(t.Context(), wrong); !errors.Is(err, errUnresolvedTarget) {
		t.Fatalf("accepted an inventory that omits the pinned target: %v", err)
	}
	config.Owner.PeerURI += "-unexpected"
	client, err = NewWorkloadPlanClient(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReadWorkloadPlan(t.Context(), query); !errors.Is(err, errOwnerUnavailable) || calls.Load() != 0 {
		t.Fatalf("an unpinned owner received a plan read: %v", err)
	}
}

func workloadPlanTestQuery(t *testing.T) (WorkloadPlanQuery, store.FenceTarget) {
	t.Helper()
	target := store.FenceTarget{Kind: "workloads", TargetID: "current-workloads"}
	previous := store.FenceTarget{Kind: "workloads", TargetID: "previous-workloads"}
	targets := []store.FenceTarget{target, previous}
	return WorkloadPlanQuery{Scope: testReadScope(t, targets), ProtectedTargets: targets, ComponentID: "web", ProfileID: "profile-1"}, target
}

func workloadPlanTestConfig(t *testing.T, query WorkloadPlanQuery, target store.FenceTarget,
	edit func(*wireResponse, *workloadPlanData), calls *atomic.Int32) WorkloadPlanConfig {
	t.Helper()
	const installation = "test-installation"
	const renderer = "spiffe://d6.test/renderer/workload-plans"
	ca := newTransportTestCA(t)
	owner := ownerConfigForTest(t, ca, "workload-plan", func(w http.ResponseWriter, req *http.Request) {
		if calls != nil {
			calls.Add(1)
		}
		var request wireRequest
		wantScope, _ := newWireScope(installation, query.Scope)
		if json.NewDecoder(req.Body).Decode(&request) != nil || request.Version != 1 || !jwsv1.ValidJTI(request.RequestID) ||
			request.Scope != wantScope || req.Method != http.MethodPost || req.URL.RequestURI() != "/v1/readback" ||
			req.Header.Get("Authorization") != "" || req.Header.Get("Cache-Control") != "no-store" || req.TLS == nil ||
			len(req.TLS.VerifiedChains) != 1 || len(req.TLS.PeerCertificates) == 0 ||
			!ownerhttp.MatchesPeerURI(req.TLS.PeerCertificates[0], renderer) || len(request.Items) != 1 {
			t.Error("unexpected workload plan packet or transport")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		item := request.Items[0]
		selector, ok := item.Selector.(map[string]any)
		profile, hasProfile := selector["profileId"]
		if item.Target != target || item.Kind != workloadPlanKind || !ok || selector["componentId"] != query.ComponentID ||
			hasProfile != (query.ProfileID != "") || (hasProfile && profile != query.ProfileID) {
			t.Error("unexpected workload plan selector")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		read := time.Now()
		reply := wireResponse{Version: 1, RequestID: request.RequestID, Scope: wantScope, Results: []wireResult{{
			ItemID: item.ItemID, Target: target, Kind: workloadPlanKind, Result: statusevidence.Confirmed,
			Value: &wireValue{SnapshotID: "snapshot-1", MeasuredAt: timestamp{read.Add(-time.Minute)}, ReadAt: timestamp{read}},
		}}}
		data := workloadPlanData{
			ProfileID: "profile-1", ClusterID: "cluster-1", NamespaceUID: "ns-uid", ServiceAccountUID: "sa-uid",
			VaultAuthMount: "kubernetes/staging", VaultRole: "workload-role", VaultAudience: "urn:iori:staging",
			ACLDigest: testPlanDigest, LaunchPlanDigest: testPlanDigest, ProfileDigest: testPlanDigest,
			Bindings: []bindingData{
				{Kind: "secret", ID: "ise-00000000000000001", Version: "2", Slot: "TOKEN"},
				{Kind: "database", ID: "provider", Version: "v1", Slot: "DATABASE_URL"},
			},
			Render: []WorkloadRenderBinding{
				{Slot: "TOKEN", EnvName: "TOKEN", VaultDataPath: "iori/data/account/project/environment/secret/item/2", VaultKVVersion: 1, Key: "token", FileName: "token.json"},
				{Slot: "DATABASE_URL", EnvName: "DATABASE_URL", VaultDataPath: "db/data/database/v1", VaultKVVersion: 17, Key: "url", FileName: "db.json", DatabaseBindingDigest: testPlanDigest},
			},
		}
		if edit != nil {
			edit(&reply, &data)
		}
		if reply.Results[0].Value != nil {
			raw, err := json.Marshal(data)
			if err != nil {
				t.Error(err)
				return
			}
			reply.Results[0].Value.Data = raw
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(reply); err != nil && !strings.Contains(err.Error(), "closed") {
			t.Error(err)
		}
	})
	return WorkloadPlanConfig{InstallationID: installation, Target: target, Owner: ownerhttp.Config{
		Origin: owner.Origin, PeerURI: owner.PeerURI, RootCAs: owner.RootCAs,
		ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", renderer),
	}}
}
