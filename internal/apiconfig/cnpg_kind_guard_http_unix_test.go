//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestKindGuardHTTPBoundsDispatch(t *testing.T) {
	challenge := dbordereffect.CNPGGuardChallenge{Nonces: []string{"one", "two", "three"}}
	first := auditFixtureJSON(t, cnpgKindGuardResponse{Version: 1, Challenge: &challenge})
	signed := &dbordereffect.CNPGSignedWriterGuardLease{Signature: []byte("for subsequent verification")}
	second := auditFixtureJSON(t, cnpgKindGuardResponse{Version: 1, Signed: signed})
	both := auditFixtureJSON(t, cnpgKindGuardResponse{Version: 1, Signed: signed, Challenge: &challenge})
	for _, tc := range []struct {
		name     string
		answers  [][]byte
		dispatch int
		ok       bool
	}{
		{"cached", [][]byte{second}, 0, true}, {"collect", [][]byte{first, second}, 1, true},
		{"duplicate", [][]byte{first, first}, 1, false}, {"both", [][]byte{both}, 0, false},
		{"extra", [][]byte{append(first, ' ')}, 0, false}, {"empty", [][]byte{[]byte(`{"version":1}`)}, 0, false},
		{"foreign", [][]byte{[]byte(`{"version":2,"challenge":{"nonces":["one","two","three"]}}`)}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			posts, dispatches := 0, 0
			post := func(_ context.Context, raw []byte) ([]byte, error) {
				var req cnpgKindGuardRequest
				if !decodeDatabaseOwnerPacket(raw, &req) || req.Version != 1 || len(req.Receipts) != posts*3 || posts >= len(tc.answers) {
					t.Fatal("unexpected guard post")
				}
				posts++
				return tc.answers[posts-1], nil
			}
			dispatch := func(_ context.Context, challenge dbordereffect.CNPGGuardChallenge) ([]dbordereffect.CNPGGuardReceipt, error) {
				dispatches++
				if len(challenge.Nonces) != 3 {
					t.Fatal("challenge changed")
				}
				return make([]dbordereffect.CNPGGuardReceipt, 3), nil
			}
			result, err := readCNPGKindLease(t.Context(), post, dispatch)
			if (err == nil) != tc.ok || dispatches != tc.dispatch || posts != len(tc.answers) || (tc.ok && string(result.Signature) != string(signed.Signature)) {
				t.Fatalf("unexpected exchange %d/%d: %v", posts, dispatches, err)
			}
		})
	}
}

func TestKindGuardServiceIsolatedFromExternalAuthority(t *testing.T) {
	f := newCNPGNativeAuditAuthorityFixture(t, 4*time.Second)
	begin := cnpgKindGuardRequest{Version: 1}
	f.expect(t, f.readerClient, f.readerURL+cnpgKindGuardPath, begin, http.StatusNotFound)
	listener := effectTestListener(t)
	port := f.config.Reader
	port.Listen.Address = listener.Addr().String()
	server, err := port.listener(4 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	service := &cnpgKindGuardService{open: func(context.Context) (*dbordereffect.CNPGGuardWitness, error) {
		return nil, dborderowner.ErrUnavailable
	}}
	authority := cnpgAuditCutAuthority{kind: &dbordereffect.CNPGKindAuditWindow{}, guard: service}
	server.Handler = port.protect(4*time.Second, http.HandlerFunc(authority.serveReader))
	effectTestServe(t, server, listener)
	url := "https://" + listener.Addr().String() + cnpgKindGuardPath
	f.expect(t, f.readerClient, url+"?admin=true", begin, http.StatusNotFound)
	f.expect(t, f.readerClient, url, map[string]any{"version": 1, "token": "ignored"}, http.StatusBadRequest)
	f.expect(t, f.readerClient, url, cnpgKindGuardRequest{Version: 2}, http.StatusBadRequest)
	f.expect(t, f.readerClient, url, begin, http.StatusServiceUnavailable)
	service.mu.Lock()
	service.cached = auditFixtureJSON(t, cnpgKindGuardResponse{Version: 1, Signed: &dbordereffect.CNPGSignedWriterGuardLease{Signature: []byte("witness")}})
	service.refresh = time.Now().Add(time.Second)
	service.mu.Unlock()
	status, body, err := cnpgAuditTestPost(t.Context(), f.readerClient, url, auditFixtureJSON(t, begin))
	var response cnpgKindGuardResponse
	if err != nil || status != http.StatusOK || json.Unmarshal(body, &response) != nil || response.Signed == nil || string(response.Signed.Signature) != "witness" {
		t.Fatalf("pinned reader could not access live evidence: %d, %v", status, err)
	}
	service.mu.Lock()
	service.refresh = time.Now().Add(-time.Second)
	service.mu.Unlock()
	f.expect(t, f.readerClient, url, begin, http.StatusServiceUnavailable)
}

func TestCNPGKindGuardCallerTimeoutDoesNotRestartProbeSet(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	finished := make(chan struct{})
	reply := auditFixtureJSON(t, cnpgKindGuardResponse{Version: 1, Signed: &dbordereffect.CNPGSignedWriterGuardLease{Signature: []byte("lease")}})
	first := true
	post := func(call context.Context, _ []byte) ([]byte, error) {
		if first {
			first = false
			entered <- struct{}{}
			select {
			case <-release:
				close(finished)
			case <-call.Done():
				return nil, call.Err()
			}
		}
		return reply, nil
	}
	read := boundedCNPGKindLeaseReader(time.Second, post, nil)
	result := make(chan error, 1)
	go func() { _, err := read(ctx); result <- err }()
	<-entered
	cancel()
	if err := <-result; err == nil {
		t.Fatal("timed-out caller obtained a permit")
	}
	second, cancelSecond := context.WithCancel(t.Context())
	cancelSecond()
	if _, err := read(second); err == nil {
		t.Fatal("cancelled caller obtained a permit")
	}
	close(release)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("caller lifetime closed independent collection")
	}
	if signed, err := read(t.Context()); err != nil || string(signed.Signature) != "lease" {
		t.Fatalf("next probe did not obtain the completed lease: %v", err)
	}
}
