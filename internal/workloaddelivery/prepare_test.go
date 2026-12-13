// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloaddelivery

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

func TestPrepareProtectedBatchRetainsOnlyExactResponseBinding(t *testing.T) {
	config := deliveryFixture()
	config.KanameOrigin = "https://kaname.example"
	config.VaultOrigin = "https://vault.example"
	config.Bindings = config.Bindings[:1]
	pod := PrepareQuery{PodName: "job-worker-pod", PodUID: testPod, ProfileID: config.Scope.ProfileID,
		LaunchPlanDigest: config.Scope.LaunchPlanDigest, MaterialDigest: "sha256:" + strings.Repeat("c", 64)}
	const federation = "federation.workload.assertion"
	for _, test := range []struct {
		name  string
		alter func(*PrepareResponse)
	}{
		{name: "exact"},
		{name: "attempt", alter: func(r *PrepareResponse) { r.AttemptID = testPod }},
		{name: "name", alter: func(r *PrepareResponse) { r.Pod.PodName = "other-pod" }},
		{name: "uid", alter: func(r *PrepareResponse) { r.Pod.PodUID = testForeignPod }},
		{name: "profile", alter: func(r *PrepareResponse) { r.Pod.ProfileID = "other-profile" }},
		{name: "plan", alter: func(r *PrepareResponse) { r.Pod.LaunchPlanDigest = pod.MaterialDigest }},
		{name: "material", alter: func(r *PrepareResponse) { r.Pod.MaterialDigest = pod.LaunchPlanDigest }},
		{name: "reserved filename", alter: func(r *PrepareResponse) { r.Values[0].FileName = PrepareMarkerFileName }},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := isolatedTestHTTPS(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				raw, err := io.ReadAll(r.Body)
				var request PrepareRequest
				if err != nil || !jwsv1.DecodeCanonical(raw, &request) || !request.Valid() || request.Pod != pod ||
					string(request.ProfileAssertion) != testAssertion || string(request.FederationAssertion) != federation ||
					r.URL.RequestURI() != PreparePath || r.Method != http.MethodPost {
					t.Error("Prepare request did not preserve the protected Pod binding")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				response := PrepareResponse{Version: PrepareWireVersion, AttemptID: request.AttemptID, Pod: request.Pod,
					Values: []PreparedValue{{FileName: "first", Version: "1", Value: "selected value"}}}
				if test.alter != nil {
					test.alter(&response)
				}
				encoded, err := EncodePrepare(response)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(encoded)
			})
			defer server.Close()
			roots := rootsForTest(server)
			batch, err := PrepareProtectedBatch(t.Context(), config, server.URL, roots, pod, testForeignPod,
				[]byte(testAssertion), []byte(federation))
			if test.alter != nil {
				if err != ErrVault || batch.Marker != (PrepareMarker{}) || batch.Values != nil || calls.Load() != 1 {
					t.Fatalf("mismatched response made a batch available: %v", err)
				}
				return
			}
			wantMarker := PrepareMarker{Version: PrepareWireVersion, AttemptID: testForeignPod, Pod: pod}
			wantValue := Value{FileName: "first", Version: 1, Value: "selected value"}
			if err != nil || batch.Marker != wantMarker || len(batch.Values) != 1 || batch.Values[0] != wantValue {
				t.Fatalf("exact response lost its binding or values: %v", err)
			}
			values, err := PrepareProtected(t.Context(), config, server.URL, roots, pod.PodName, pod.PodUID,
				pod.MaterialDigest, []byte(testAssertion), []byte(federation))
			if err != nil || len(values) != 1 || values[0] != wantValue || calls.Load() != 2 {
				t.Fatalf("values-only Prepare caller changed behavior: %v", err)
			}
			colliding := config
			colliding.Bindings = append([]Binding(nil), config.Bindings...)
			colliding.Bindings[0].FileName = PrepareMarkerFileName
			if _, err := PrepareProtectedBatch(t.Context(), colliding, server.URL, roots, pod, testForeignPod,
				[]byte(testAssertion), []byte(federation)); err != ErrConfig || calls.Load() != 2 {
				t.Fatalf("reserved filename was accepted in an approved configuration: %v", err)
			}
		})
	}
}

func TestPrepareMarkerRequiresClosedCanonicalBinding(t *testing.T) {
	config := deliveryFixture()
	marker := PrepareMarker{Version: PrepareWireVersion, AttemptID: testForeignPod, Pod: PrepareQuery{
		PodName: "job-worker-pod", PodUID: testPod, ProfileID: config.Scope.ProfileID,
		LaunchPlanDigest: config.Scope.LaunchPlanDigest, MaterialDigest: "sha256:" + strings.Repeat("c", 64),
	}}
	raw, err := EncodePrepareMarker(marker)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodePrepareMarker(raw)
	if err != nil || decoded != marker {
		t.Fatalf("marker did not preserve exact Prepare binding: %v", err)
	}
	for _, altered := range []string{
		" " + string(raw),
		strings.Replace(string(raw), `"version":1`, `"version":2`, 1),
		strings.Replace(string(raw), `"version":1`, `"values":[],"version":1`, 1),
		strings.Replace(string(raw), `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(string(raw), `"version":1`, `"receiptDigest":"invalid","version":1`, 1),
		strings.Replace(string(raw), testForeignPod, "arbitrary", 1),
		strings.Replace(string(raw), "job-worker-pod", "../job-worker-pod", 1),
		strings.Repeat(" ", MaxPrepareMarkerBytes+1),
	} {
		if _, err := DecodePrepareMarker([]byte(altered)); err != ErrConfig {
			t.Fatalf("permitted malformed marker: %v", err)
		}
	}
}

func TestPrepareProtectedJobBatchRequiresDurableAcknowledgement(t *testing.T) {
	config := deliveryFixture()
	config.KanameOrigin = "https://kaname.example"
	config.VaultOrigin = "https://vault.example"
	config.Bindings = config.Bindings[:1]
	pod := PrepareQuery{PodName: "job-run-pod", PodUID: testPod, ProfileID: config.Scope.ProfileID,
		LaunchPlanDigest: config.Scope.LaunchPlanDigest, MaterialDigest: "sha256:" + strings.Repeat("c", 64)}
	const federation = "federation.workload.assertion"
	receiptDigest := "sha256:" + strings.Repeat("d", 64)
	for _, test := range []struct {
		name  string
		alter func(*PrepareResponse)
	}{
		{name: "exact acknowledgement"},
		{name: "legacy owner echoes the attempt", alter: func(r *PrepareResponse) { r.JobAcknowledgement = nil }},
		{name: "different version", alter: func(r *PrepareResponse) { r.JobAcknowledgement.Version++ }},
		{name: "different receipt digest", alter: func(r *PrepareResponse) { r.JobAcknowledgement.ReceiptDigest = pod.MaterialDigest }},
		{name: "different scope", alter: func(r *PrepareResponse) {
			scope := config.Scope
			scope.Revision = "9"
			r.JobAcknowledgement, _ = NewJobPrepareAcknowledgement(scope, r.Pod, r.AttemptID, receiptDigest)
		}},
		{name: "different attempt", alter: func(r *PrepareResponse) {
			r.JobAcknowledgement, _ = NewJobPrepareAcknowledgement(config.Scope, r.Pod, testPod, receiptDigest)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := isolatedTestHTTPS(t, func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				var request PrepareRequest
				if err != nil || !jwsv1.DecodeCanonical(raw, &request) || !request.Valid() ||
					request.JobPrepareVersion != DurableJobPrepareVersion || request.Pod != pod || request.AttemptID != testForeignPod {
					t.Error("launcher did not request durable Job Prepare for the exact attempt")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				ack, err := NewJobPrepareAcknowledgement(config.Scope, request.Pod, request.AttemptID, receiptDigest)
				if err != nil {
					t.Errorf("could not create the receipt acknowledgement fixture: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				response := PrepareResponse{Version: PrepareWireVersion, AttemptID: request.AttemptID, Pod: request.Pod,
					Values: []PreparedValue{{FileName: "first", Version: "1", Value: "selected value"}}, JobAcknowledgement: ack}
				if test.alter != nil {
					test.alter(&response)
				}
				encoded, err := EncodePrepare(response)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(encoded)
			})
			batch, err := PrepareProtectedJobBatch(t.Context(), config, server.URL, rootsForTest(server), pod, testForeignPod,
				[]byte(testAssertion), []byte(federation))
			if test.alter != nil {
				if err != ErrVault || batch.Marker != (PrepareMarker{}) || batch.Values != nil {
					t.Fatalf("invalid acknowledgement made a batch available: %v", err)
				}
				return
			}
			wantMarker := PrepareMarker{Version: PrepareWireVersion, AttemptID: testForeignPod, Pod: pod, ReceiptDigest: receiptDigest}
			wantValue := Value{FileName: "first", Version: 1, Value: "selected value"}
			if err != nil || batch.Marker != wantMarker || len(batch.Values) != 1 || batch.Values[0] != wantValue {
				t.Fatalf("durable Job acknowledgement did not authorize the exact batch: %v", err)
			}
		})
	}
}
