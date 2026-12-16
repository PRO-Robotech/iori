// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

func TestWorkloadFenceReadPinsOwnerAndChecksFreshEvidence(t *testing.T) {
	const installation = "test-installation"
	const caller = "spiffe://d6.test/reader/workload-plan-fence"
	planQuery, target := workloadPlanTestQuery(t)
	query := WorkloadFenceQuery{InstallationID: installation, Scope: planQuery.Scope, Target: target}
	scope, err := newWireScope(installation, query.Scope)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	credential := ca.issue(t, x509.ExtKeyUsageClientAuth, "", caller)
	for _, tc := range []struct {
		name string
		edit func(*wireResponse, *profileFenceData)
		want error
	}{
		{name: "open fence"},
		{name: "missing fence", want: errOwnerUnavailable, edit: func(reply *wireResponse, _ *profileFenceData) {
			reply.Results[0].Result, reply.Results[0].Value = statusevidence.MissingOrMismatch, nil
		}},
		{name: "closed fence", want: errOwnerUnavailable, edit: func(_ *wireResponse, data *profileFenceData) { data.State = "closed" }},
		{name: "installed fence", want: errOwnerUnavailable, edit: func(_ *wireResponse, data *profileFenceData) { data.State = "installed" }},
		{name: "wrong generation", want: errOwnerUnavailable, edit: func(_ *wireResponse, data *profileFenceData) { data.InstalledFence.Generation++ }},
		{name: "wrong revision", want: errOwnerUnavailable, edit: func(_ *wireResponse, data *profileFenceData) { *data.InstalledFence.Revision++ }},
		{name: "unresolved effect", want: errOwnerUnavailable, edit: func(_ *wireResponse, data *profileFenceData) { *data.UnresolvedCount = 1 }},
		{name: "invalid inventory", want: errOwnerUnavailable, edit: func(_ *wireResponse, data *profileFenceData) { data.InventoryDigest = "opaque" }},
		{name: "stale open fence", want: errOwnerUnavailable, edit: func(reply *wireResponse, _ *profileFenceData) {
			reply.Results[0].Value.ReadAt = reply.Results[0].Value.MeasuredAt
		}},
		{name: "future read", want: errOwnerUnavailable, edit: func(reply *wireResponse, _ *profileFenceData) {
			reply.Results[0].Value.ReadAt.Time = reply.Results[0].Value.ReadAt.Add(time.Minute)
		}},
		{name: "replayed response", want: errMalformedEvidence, edit: func(reply *wireResponse, _ *profileFenceData) { reply.RequestID = "previous-request" }},
		{name: "foreign protected targets", want: errMalformedEvidence, edit: func(reply *wireResponse, _ *profileFenceData) {
			reply.Scope.ProtectedTargetsDigest = testPlanDigest
		}},
		{name: "foreign target", want: errMalformedEvidence, edit: func(reply *wireResponse, _ *profileFenceData) { reply.Results[0].Target.TargetID = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			observations := make(chan WorkloadFenceObservation, 2)
			owner := ownerConfigForTest(t, ca, "workload-effect-journal", func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				packet := readTestPacket(t, req)
				if req.URL.Path != "/v1/readback" || packet.Scope != scope || len(packet.Items) != 1 ||
					!ownerhttp.MatchesPeerURI(req.TLS.PeerCertificates[0], caller) {
					t.Error("unexpected fence endpoint, scope, or client identity")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				item := packet.Items[0]
				selector, ok := item.Selector.(map[string]any)
				if item.Kind != "fence" || item.Target != target || !ok || len(selector) != 0 {
					t.Error("expected one exact fence item with an empty selector")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				now := time.Now().UTC()
				value := &wireValue{SnapshotID: "native-" + packet.RequestID, MeasuredAt: timestamp{now.Add(-time.Minute)}, ReadAt: timestamp{now.Add(-time.Second)}}
				revision, unresolved := scope.SpecRevision, 0
				data := profileFenceData{
					InstalledFence: fenceData{Generation: scope.AssignmentGeneration, Revision: &revision},
					State:          "open", InventoryDigest: payloadTestPlan, UnresolvedCount: &unresolved,
				}
				reply := negativeResponse(packet)
				reply.Results[0].Result, reply.Results[0].Value = statusevidence.Confirmed, value
				if tc.edit != nil {
					tc.edit(&reply, &data)
				}
				observations <- WorkloadFenceObservation{
					InventoryDigest: data.InventoryDigest, SnapshotID: value.SnapshotID, MeasuredAt: value.MeasuredAt.Time, ReadAt: value.ReadAt.Time,
				}
				value.Data, _ = json.Marshal(data)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(reply)
			})
			config := WorkloadPlanConfig{InstallationID: installation, Target: target,
				Owner: ownerhttp.Config{Origin: owner.Origin, PeerURI: owner.PeerURI, RootCAs: owner.RootCAs, ClientCertificate: credential}}
			client, err := NewWorkloadFenceClient(config)
			if err != nil {
				t.Fatal(err)
			}
			observation, err := client.ReadWorkloadFence(t.Context(), query)
			if tc.want != nil {
				if !errors.Is(err, tc.want) || observation != (WorkloadFenceObservation{}) || calls.Load() != 1 {
					t.Fatalf("observation=%+v err=%v calls=%d, want no evidence and %v", observation, err, calls.Load(), tc.want)
				}
				return
			}
			if err != nil || len(observations) != 1 || observation != <-observations {
				t.Fatalf("observation=%+v err=%v", observation, err)
			}
			again, err := client.ReadWorkloadFence(t.Context(), query)
			if err != nil || len(observations) != 1 || again != <-observations ||
				again.InventoryDigest != observation.InventoryDigest || again.SnapshotID == observation.SnapshotID {
				t.Fatalf("second read must use a fresh request and preserve native metadata: %+v, %v", again, err)
			}
			foreign := query
			foreign.InstallationID = "another-installation"
			if _, err := client.ReadWorkloadFence(t.Context(), foreign); !errors.Is(err, errUnresolvedTarget) {
				t.Fatalf("uninstalled tenant was accepted: %v", err)
			}
			foreign = query
			foreign.Target.TargetID = "other"
			if _, err := client.ReadWorkloadFence(t.Context(), foreign); !errors.Is(err, errUnresolvedTarget) {
				t.Fatalf("uninstalled target was accepted: %v", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := client.ReadWorkloadFence(ctx, query); !errors.Is(err, errOwnerUnavailable) {
				t.Fatalf("canceled read was accepted: %v", err)
			}
			config.Owner.PeerURI += "-unexpected"
			client, err = NewWorkloadFenceClient(config)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.ReadWorkloadFence(t.Context(), query); !errors.Is(err, errOwnerUnavailable) || calls.Load() != 2 {
				t.Fatalf("an unpinned owner received a fence read: err=%v calls=%d", err, calls.Load())
			}
		})
	}
}

func TestWorkloadFenceRejectsIncompleteIdentity(t *testing.T) {
	plan, _ := workloadPlanTestQuery(t)
	scope, err := newWireFenceScope("test-installation", plan.Scope)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	revision, unresolved := scope.SpecRevision, 0
	data, err := json.Marshal(profileFenceData{
		InstalledFence: fenceData{Generation: scope.AssignmentGeneration, Revision: &revision},
		State:          "open", InventoryDigest: payloadTestPlan, UnresolvedCount: &unresolved,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, identity string }{
		{"null", `null`},
		{"empty", `{}`},
		{"missing ServiceAccount UID", `{"clusterId":"cluster","namespaceUid":"ns","deploymentUid":"dep"}`},
		{"invalid Deployment UID", `{"clusterId":"cluster","namespaceUid":"ns","deploymentUid":"/dep","serviceAccountUid":"sa"}`},
		{"duplicate object UID", `{"clusterId":"cluster","namespaceUid":"ns","deploymentUid":"dep","serviceAccountUid":"dep"}`},
		{"extra field", `{"clusterId":"cluster","namespaceUid":"ns","deploymentUid":"dep","serviceAccountUid":"sa","namespace":"account"}`},
		{"repeated field", `{"clusterId":"cluster","namespaceUid":"ns","deploymentUid":"dep","serviceAccountUid":"sa","serviceAccountUid":"other"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := string(data[:len(data)-1]) + `,"workloadIdentity":` + tc.identity + "}"
			result := wireResult{Result: statusevidence.Confirmed, Value: &wireValue{
				SnapshotID: "native-fence", MeasuredAt: timestamp{now}, ReadAt: timestamp{now}, Data: json.RawMessage(wire),
			}}
			got, err := decodeOpenWorkloadFence(t.Context(), result, scope, now)
			if got != (WorkloadFenceObservation{}) || !errors.Is(err, errOwnerUnavailable) {
				t.Fatalf("invalid fence identity accepted: %+v, %v", got, err)
			}
		})
	}
}
