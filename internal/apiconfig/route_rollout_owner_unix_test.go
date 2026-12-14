//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/routeeffectapi"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestRouteRolloutIsolatesObserverPath(t *testing.T) {
	const (
		controlPeer  = "spiffe://fixture.test/route/control"
		listenerPeer = "spiffe://fixture.test/route/listener"
		permitPeer   = "spiffe://fixture.test/slot-a/permit"
		observerPeer = "spiffe://fixture.test/slot-a/observer"
		statusPeer   = "spiffe://fixture.test/slot-a/status"
		slotTarget   = "target-a"
	)
	scope := routeledger.Scope{InstallationID: "fixture", TargetID: "route-target", RouteID: "route-a", RouteVersion: "v1",
		Address: store.Address{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	owner := new(routeledger.FenceOwner)
	control, err := routeeffectapi.New(routeeffectapi.Config{Scope: scope, ControllerID: "controller-a", PeerURI: controlPeer, Rollout: true}, owner)
	if err != nil {
		t.Fatal(err)
	}
	profile := routeRolloutProfile{Slots: []routeRolloutSlotProfile{{TargetID: slotTarget, PermitPeerURI: permitPeer}}}
	expires := time.Now().Add(time.Minute)
	server := &http.Server{TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{{Leaf: launchAdmissionTestPeer(t, listenerPeer, expires)}},
		VerifyConnection: func(state tls.ConnectionState) error {
			if ownerhttp.MatchesPeerURI(state.PeerCertificates[0], controlPeer) {
				return nil
			}
			return errors.New("unexpected control peer")
		},
	}}
	result := func(handler http.Handler, path, peer string) int {
		t.Helper()
		leaf := launchAdmissionTestPeer(t, peer, expires)
		state := tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
			PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		if err := server.TLSConfig.VerifyConnection(state); err != nil {
			t.Fatalf("peer %s rejected before HTTP routing: %v", peer, err)
		}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = &state
		reply := httptest.NewRecorder()
		handler.ServeHTTP(reply, req)
		return reply.Code
	}
	withoutObserver, err := profile.withRolloutReaders(control, owner, scope, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := result(withoutObserver, rolloutbridge.AppliedPath, controlPeer); got != http.StatusNotFound {
		t.Fatalf("disabled applied path returned HTTP %d", got)
	}
	profile.Slots[0].ObserverPeerURI = listenerPeer
	if err := profile.allowRolloutPeers(server); err == nil {
		t.Fatal("the route listener identity was accepted as the observer")
	}
	profile.Slots[0].ObserverPeerURI = observerPeer
	profile.Slots[0].StatusPeerURI = statusPeer
	if err := profile.allowRolloutPeers(server); err != nil {
		t.Fatal(err)
	}
	handler, err := profile.withRolloutReaders(control, owner, scope, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path, peer string
		status     int
	}{
		{rolloutbridge.AppliedPath, observerPeer, http.StatusBadRequest},
		{rolloutbridge.AppliedPath, statusPeer, http.StatusBadRequest},
		{rolloutbridge.AppliedPath, permitPeer, http.StatusForbidden},
		{rolloutbridge.AppliedPath, controlPeer, http.StatusForbidden},
		{rolloutbridge.PermitPath, observerPeer, http.StatusForbidden},
		{rolloutbridge.PermitPath, statusPeer, http.StatusForbidden},
		{routeeffectapi.Path, observerPeer, http.StatusForbidden},
		{routeeffectapi.Path, statusPeer, http.StatusForbidden},
	} {
		if got := result(handler, test.path, test.peer); got != test.status {
			t.Errorf("%s as %s returned HTTP %d, want %d", test.path, test.peer, got, test.status)
		}
	}
}
