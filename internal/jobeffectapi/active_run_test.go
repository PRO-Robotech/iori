// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jobledger"
)

func TestActiveRunReaderConfirmsExactRun(t *testing.T) {
	const peer = "spiffe://iori.test/readers/job-delivery"
	packet := activeRunTestPacket()
	config := ActiveRunReaderConfig{Scope: testScope, ControllerID: "controller-7", PeerURIs: []string{peer}}
	var got jobledger.ActiveRunQuery
	reader, err := NewActiveRunReader(config, activeRunObserverFunc(func(_ context.Context, q jobledger.ActiveRunQuery) error {
		got = q
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	response := postActiveRun(reader, activeRunTLS(t, peer), activeRunTestBody(t, packet), nil)
	want := jobledger.ActiveRunQuery{Gate: jobledger.Gate{Scope: testScope, Pair: testPair, ControllerID: "controller-7", Open: true},
		Key: testKey, Slot: jobledger.Slot(packet.Slot), JobUID: packet.JobUID,
		DefinitionDigest: packet.DefinitionDigest, ChangeDigest: packet.ChangeDigest}
	if got != want {
		t.Fatalf("observed query = %+v, want %+v", got, want)
	}
	wantBody := `{"requestId":"` + packet.RequestID + `","result":"confirmed","version":1}`
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != wantBody {
		t.Fatalf("confirmation returned %d %q", response.Code, response.Body)
	}
}

func TestActiveRunReaderRejectsUntrustedOrChangedRequests(t *testing.T) {
	const peer = "spiffe://iori.test/readers/job-vault-guard"
	const otherPeer = "spiffe://iori.test/readers/job-delivery"
	packet := activeRunTestPacket()
	body := activeRunTestBody(t, packet)
	var failed error
	calls := 0
	config := ActiveRunReaderConfig{Scope: testScope, ControllerID: "controller-7", PeerURIs: []string{peer, otherPeer}}
	reader, err := NewActiveRunReader(config, activeRunObserverFunc(func(context.Context, jobledger.ActiveRunQuery) error {
		calls++
		return failed
	}))
	if err != nil {
		t.Fatal(err)
	}
	trusted := activeRunTLS(t, peer)
	older := *trusted
	older.Version = tls.VersionTLS12
	for _, test := range []struct {
		name   string
		tls    *tls.ConnectionState
		body   string
		mutate func(*http.Request)
		status int
	}{
		{name: "missing client certificate", tls: nil, body: body, status: http.StatusForbidden},
		{name: "control peer", tls: activeRunTLS(t, testPeer), body: body, status: http.StatusForbidden},
		{name: "TLS 1.2", tls: &older, body: body, status: http.StatusForbidden},
		{name: "credential header", tls: trusted, body: body, status: http.StatusBadRequest, mutate: func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer claim")
		}},
		{name: "controller action", tls: trusted, body: `{"action":"start",` + body[1:], status: http.StatusBadRequest},
		{name: "duplicate request id", tls: trusted, body: strings.Replace(body, `"requestId":`, `"requestId":"duplicate","requestId":`, 1), status: http.StatusBadRequest},
		{name: "non-canonical body", tls: trusted, body: body + "\n", status: http.StatusBadRequest},
		{name: "wrong owner", tls: trusted, body: strings.Replace(body, `"ownerId":"owner"`, `"ownerId":"elsewhere"`, 1), status: http.StatusForbidden},
		{name: "wrong target", tls: trusted, body: strings.Replace(body, `"targetId":"job-target"`, `"targetId":"elsewhere"`, 1), status: http.StatusForbidden},
		{name: "wrong controller", tls: trusted, body: strings.Replace(body, `"controllerId":"controller-7"`, `"controllerId":"elsewhere"`, 1), status: http.StatusForbidden},
		{name: "wrong environment", tls: trusted, body: strings.Replace(body, `"environmentId":"dev"`, `"environmentId":"elsewhere"`, 1), status: http.StatusForbidden},
		{name: "wrong object name", tls: trusted, body: strings.Replace(body, packet.Slot.Name, "different-job", 1), status: http.StatusForbidden},
		{name: "invalid object uid", tls: trusted, body: strings.Replace(body, packet.JobUID, "another-object", 1), status: http.StatusBadRequest},
		{name: "oversized stream", tls: trusted, body: strings.Repeat("a", maxActiveRunBody+1), status: http.StatusRequestEntityTooLarge, mutate: func(r *http.Request) {
			r.ContentLength = -1
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := postActiveRun(reader, test.tls, test.body, test.mutate)
			if response.Code != test.status || strings.Contains(response.Body.String(), "confirmed") || calls != 0 {
				t.Fatalf("response = %d %q, owner calls = %d", response.Code, response.Body, calls)
			}
		})
	}
	failed = jobledger.ErrStale
	response := postActiveRun(reader, activeRunTLS(t, otherPeer), body, nil)
	if response.Code != http.StatusConflict || strings.Contains(response.Body.String(), "confirmed") || calls != 1 {
		t.Fatalf("stale run returned %d %q, owner calls = %d", response.Code, response.Body, calls)
	}
}

func activeRunTLS(t *testing.T, peer string) *tls.ConnectionState {
	t.Helper()
	state := testTLS(t, peer)
	state.Version = tls.VersionTLS13
	return state
}

type activeRunObserverFunc func(context.Context, jobledger.ActiveRunQuery) error

func (f activeRunObserverFunc) ObserveActiveRun(ctx context.Context, q jobledger.ActiveRunQuery) error {
	return f(ctx, q)
}

func activeRunTestPacket() activeRunRequest {
	return activeRunRequest{Version: 1, RequestID: "2c4a76ae-85e3-44b5-930e-64540088ea96",
		OwnerID: testScope.OwnerID, TargetID: testScope.TargetID, ControllerID: "controller-7",
		Pair: pairWire{Generation: decimal(testPair.Generation), Revision: decimal(testPair.Revision), TargetsDigest: testPair.TargetsDigest},
		Key: activeRunKey{InstallationID: testKey.InstallationID, Address: activeRunAddress(testKey.Address),
			ComponentID: testKey.ComponentID, RunKey: testKey.RunKey},
		DefinitionDigest: testDigest, ChangeDigest: "sha256:" + strings.Repeat("2", 64),
		Slot: activeRunSlot{ClusterID: "cluster-one", Namespace: testScope.Address.AccountID,
			NamespaceUID: "313d102a-a27e-48d7-8a5d-707b928e0a6e", Name: jobledger.JobName(testKey)},
		JobUID: "3094aaef-e365-45a0-9e89-8e17055d0542"}
}

func activeRunTestBody(t *testing.T, packet activeRunRequest) string {
	t.Helper()
	raw, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	body, err := jcs.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func postActiveRun(handler http.Handler, state *tls.ConnectionState, body string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, ActiveRunPath, strings.NewReader(body))
	r.TLS = state
	r.Header.Set("Content-Type", "application/json")
	if mutate != nil {
		mutate(r)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}
