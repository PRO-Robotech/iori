// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func TestWorkloadProjectionClientUsesPinnedMTLSAndFreshExactQuery(t *testing.T) {
	query := projectionClientQuery()
	seen := make(map[string]bool)
	var mu sync.Mutex
	owner := projectionTestOwner(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		var request workloadProjectionRequest
		if err != nil || json.Unmarshal(raw, &request) != nil || request.Version != 1 || !jwsv1.ValidJTI(request.RequestID) ||
			request.Query != wireWorkloadProjectionQuery(query) || r.Method != http.MethodPost || r.URL.Path != WorkloadProjectionPath ||
			r.Header.Get("Authorization") != "" || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 {
			t.Error("unexpected authenticated projection request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		canonical, err := canonicalProjectionJSON(request)
		if err != nil || !bytes.Equal(canonical, raw) {
			t.Error("projection request was not canonical")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		replayed := seen[request.RequestID]
		seen[request.RequestID] = true
		count := len(seen)
		mu.Unlock()
		if replayed {
			t.Error("projection query reused its challenge")
			w.WriteHeader(http.StatusConflict)
			return
		}
		reply := projectionClientResponse(request, time.Now().UTC())
		if count == 2 {
			reply.Result, reply.Expected, reply.Applied = "missing", nil, nil
		}
		encoded, err := canonicalProjectionJSON(reply)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(encoded)
	})
	cfg := WorkloadProjectionClientConfig{InstallationID: query.Scope.InstallationID, ClusterID: query.Scope.ClusterID, Vault: query.Vault, Owner: owner}
	client, err := NewWorkloadProjectionClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	first, err := client.ReadWorkloadProjection(t.Context(), query)
	want := vaultgrant.AppliedProjection{Revision: "21", Digest: provenanceDigest("8")}
	if err != nil || first == nil || first.Query != query || first.Applied != want || first.Expected != want {
		t.Fatalf("unexpected projection: %#v, %v", first, err)
	}
	missing, err := client.ReadWorkloadProjection(t.Context(), query)
	if err != nil || missing != nil {
		t.Fatalf("missing projection: %#v, %v", missing, err)
	}
	foreign := query
	foreign.Vault.Origin = "https://other-vault.test"
	if response, err := client.ReadWorkloadProjection(t.Context(), foreign); response != nil || !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("foreign Vault query was accepted: %#v, %v", response, err)
	}
	cfg.Owner.PeerURI = "spiffe://test/projection/wrong-owner"
	wrongPeer, err := NewWorkloadProjectionClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if response, err := wrongPeer.ReadWorkloadProjection(t.Context(), query); response != nil || !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("wrong mTLS peer was accepted: %#v, %v", response, err)
	}
	sameOrigin := cfg
	sameOrigin.Vault.Origin = owner.Origin + "/"
	if _, err := NewWorkloadProjectionClient(sameOrigin); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("Vault origin was accepted as an ACL owner: %v", err)
	}
	cfg.Owner.Timeout = workloadProjectionBudget + time.Millisecond
	if _, err := NewWorkloadProjectionClient(cfg); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("over-budget client was accepted: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Fatalf("unexpected projection traffic: %d requests", len(seen))
	}
}

func TestWorkloadProjectionReplyRequiresClosedCurrentEvidence(t *testing.T) {
	query := projectionClientQuery()
	request := workloadProjectionRequest{Version: 1, RequestID: brokerUID("9"), Query: wireWorkloadProjectionQuery(query)}
	now := time.Now().UTC()
	for _, tc := range []struct {
		name   string
		change func(*workloadProjectionResponse)
		recode func([]byte) []byte
	}{
		{name: "challenge replay", change: func(r *workloadProjectionResponse) { r.RequestID = brokerUID("1") }},
		{name: "changed protocol version", change: func(r *workloadProjectionResponse) { r.Version = 2 }},
		{name: "Vault namespace substitution", change: func(r *workloadProjectionResponse) { r.Query.Vault.Namespace = "other-vault" }},
		{name: "workload revision substitution", change: func(r *workloadProjectionResponse) { r.Query.Scope.Revision = "3" }},
		{name: "stale measurement", change: func(r *workloadProjectionResponse) { r.MeasuredAt = now.Add(-6 * time.Second) }},
		{name: "future read", change: func(r *workloadProjectionResponse) { r.ReadAt = now.Add(6 * time.Second) }},
		{name: "old read", change: func(r *workloadProjectionResponse) { r.ReadAt = now.Add(-time.Second) }},
		{name: "observed revision differs", change: func(r *workloadProjectionResponse) { r.Applied.Revision = "22" }},
		{name: "observed digest differs", change: func(r *workloadProjectionResponse) { r.Applied.Digest = provenanceDigest("9") }},
		{name: "invalid projection", change: func(r *workloadProjectionResponse) { r.Applied.Revision, r.Expected.Revision = "0", "0" }},
		{name: "partial projection", change: func(r *workloadProjectionResponse) { r.Applied = nil }},
		{name: "missing with evidence", change: func(r *workloadProjectionResponse) { r.Result = "missing" }},
		{name: "unavailable", change: func(r *workloadProjectionResponse) { r.Result = "unavailable" }},
		{name: "noncanonical response", recode: func(b []byte) []byte { return append(b, ' ') }},
		{name: "unknown member", recode: func(b []byte) []byte { return append([]byte(`{"aardvark":null,`), b[1:]...) }},
		{name: "duplicate member", recode: func(b []byte) []byte { return append(b[:len(b)-1], []byte(`,"version":1}`)...) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := projectionClientResponse(request, now)
			if tc.change != nil {
				tc.change(&reply)
			}
			encoded, err := canonicalProjectionJSON(reply)
			if err != nil {
				t.Fatal(err)
			}
			if tc.recode != nil {
				encoded = tc.recode(encoded)
			}
			if got, err := decodeWorkloadProjection(encoded, request, query, now, now); got != nil || !errors.Is(err, ErrApprovalUnavailable) {
				t.Fatalf("invalid proof accepted: %#v, %v", got, err)
			}
		})
	}
}

func TestJobProjectionPinsModeAndExactNativeRun(t *testing.T) {
	deployment := projectionClientQuery()
	legacy, err := canonicalProjectionJSON(wireWorkloadProjectionQuery(deployment))
	if err != nil || bytes.Contains(legacy, []byte(`"job"`)) {
		t.Fatalf("Deployment received a Job-only field: %s, %v", legacy, err)
	}
	query := deployment
	scope := query.Scope
	key := jobledger.Key{InstallationID: scope.InstallationID, ComponentID: scope.ComponentID, RunKey: "run-a",
		Address: store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}}
	query.Job = workloadgrant.JobProvenance{OwnerID: "owner-a", TargetID: query.FenceTargetID, ControllerID: "controller-a",
		RunKey: key.RunKey, DefinitionDigest: provenanceDigest("b"), ChangeDigest: provenanceDigest("c"), Name: jobledger.JobName(key), UID: brokerUID("8")}
	query.FenceInventoryDigest, _ = jobProjectionFenceDigest(query)
	base := WorkloadProjectionClient{installation: scope.InstallationID, cluster: scope.ClusterID, vault: query.Vault}
	job := base
	job.jobTarget = query.FenceTargetID
	if !job.accepts(query) || job.accepts(deployment) || base.accepts(query) || !base.accepts(deployment) {
		t.Fatal("protected Job and Deployment modes were confused")
	}
	wrong := query
	wrong.Job.UID = brokerUID("9")
	if job.accepts(wrong) {
		t.Fatal("accepted a different native Job UID under the original commitment")
	}
	wrong = query
	wrong.FenceTargetID, wrong.Job.TargetID = "other-jobs", "other-jobs"
	wrong.FenceInventoryDigest, _ = jobProjectionFenceDigest(wrong)
	if job.accepts(wrong) {
		t.Fatal("accepted an internally consistent projection for the wrong Job target")
	}
	now := time.Now().UTC()
	request := workloadProjectionRequest{Version: 1, RequestID: brokerUID("4"), Query: wireWorkloadProjectionQuery(query)}
	for _, tc := range []struct {
		name   string
		change func(*workloadProjectionQueryWire)
	}{
		{"exact Job and scope", nil},
		{"UID substitution", func(q *workloadProjectionQueryWire) { q.Job.UID = brokerUID("9") }},
		{"Job omitted", func(q *workloadProjectionQueryWire) { q.Job = workloadgrant.JobProvenance{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := projectionClientResponse(request, now)
			if tc.change != nil {
				tc.change(&reply.Query)
			}
			raw, err := canonicalProjectionJSON(reply)
			if err != nil {
				t.Fatal(err)
			}
			got, err := decodeWorkloadProjection(raw, request, query, now, now)
			if tc.change != nil {
				if got != nil || !errors.Is(err, ErrApprovalUnavailable) {
					t.Fatalf("accepted mismatched Job projection: %+v, %v", got, err)
				}
			} else if err != nil || got == nil || got.Query != query {
				t.Fatalf("did not restore exact Job projection: %+v, %v", got, err)
			}
		})
	}
}

func projectionClientResponse(request workloadProjectionRequest, now time.Time) workloadProjectionResponse {
	return workloadProjectionResponse{workloadProjectionRequest: request, Result: "confirmed", MeasuredAt: now, ReadAt: now,
		Expected: &workloadProjectionValueWire{Revision: "21", Digest: provenanceDigest("8")},
		Applied:  &workloadProjectionValueWire{Revision: "21", Digest: provenanceDigest("8")}}
}

func projectionClientQuery() WorkloadProjectionQuery {
	approval := brokerApproval()
	return WorkloadProjectionQuery{Scope: approval.Scope,
		Vault:         vaultkv.Endpoint{Origin: "https://vault.test", Namespace: approval.Scope.VaultNamespace, KVMount: "iori", AuthMode: vaultkv.AuthProtectedOAuth},
		FenceTargetID: approval.FenceTargetID, ProtectedTargetsDigest: approval.ProtectedTargetsDigest, FenceInventoryDigest: approval.FenceInventoryDigest,
		MaterialDigest: approval.Query.MaterialDigest, ACLDigest: approval.ACLDigest, VaultAudience: approval.VaultAudience,
		ServiceAccountID: approval.ServiceAccountID, ClientID: approval.ClientID}
}

func projectionTestOwner(t *testing.T, handler http.HandlerFunc) ownerhttp.Config {
	t.Helper()
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Projection test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)}
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.CreateCertificate(rand.Reader, ca, ca, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	certificate := func(serial int64, peer string, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		uri, err := url.Parse(peer)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), URIs: []*url.URL{uri}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
			NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, public, caPrivate)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}
	}
	const ownerPeer = "spiffe://test/projection/owner"
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate(2, ownerPeer, x509.ExtKeyUsageServerAuth)},
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	t.Cleanup(server.Close)
	return ownerhttp.Config{Origin: server.URL, RootCAs: roots, PeerURI: ownerPeer,
		ClientCertificate: certificate(3, "spiffe://test/projection/reader", x509.ExtKeyUsageClientAuth)}
}
