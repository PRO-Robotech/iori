// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

func TestActiveRouteClientCapturesOnlyForTheExactPeerAndRequest(t *testing.T) {
	cfg, packet := activeRouteOwnerFixture(t)
	journal := new(activeRouteJournalTest)
	handler, err := NewActiveRouteOwner(cfg, journal)
	if err != nil {
		t.Fatal(err)
	}
	ca := newTransportTestCA(t)
	origin := startTransportTestOwner(t, &tls.Config{
		Certificates: []tls.Certificate{ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", transportTestPeer)},
		ClientCAs:    ca.pool, ClientAuth: tls.RequireAndVerifyClientCert,
	}, handler.ServeHTTP)
	open := func(peer, endpoint string) *ActiveRouteClient {
		t.Helper()
		client, err := NewActiveRouteClient(cfg.Scope, endpoint, ownerhttp.Config{Origin: origin, PeerURI: transportTestPeer,
			RootCAs: ca.pool, ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", peer), Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	client := open(cfg.ControllerURI, cfg.Endpoint)
	query := routeledger.ActiveQuery{Scope: cfg.Scope, ComponentID: cfg.ComponentID,
		Generation: int64(packet.Scope.AssignmentGeneration), Revision: int64(packet.Scope.SpecRevision), TargetsDigest: packet.Scope.ProtectedTargetsDigest}
	first, err := client.CaptureActive(t.Context(), query, cfg.ControllerID, "fresh-1")
	if err != nil || first.Result != statusevidence.Confirmed || first.Route == nil || first.Route.Probe == nil ||
		first.Route.Endpoint != cfg.Endpoint || !first.ValidThrough.Equal(first.MeasuredAt) || !first.Route.Probe.TLSVerified {
		t.Fatalf("capture = %+v, %v", first, err)
	}
	replay, err := client.CaptureActive(t.Context(), query, cfg.ControllerID, "fresh-1")
	if err != nil || replay.SnapshotID != first.SnapshotID || !replay.MeasuredAt.Equal(first.MeasuredAt) {
		t.Fatalf("exact capture replay = %+v, %v", replay, err)
	}
	second, err := client.CaptureActive(t.Context(), query, cfg.ControllerID, "fresh-2")
	if err != nil || second.SnapshotID == first.SnapshotID {
		t.Fatalf("fresh request reused the immutable snapshot: %+v, %v", second, err)
	}
	if _, err := client.CaptureActive(t.Context(), query, "another-controller", "fresh-1"); !errors.Is(err, errMalformedEvidence) {
		t.Fatalf("expected-ID mismatch accepted the owner's snapshot: %v", err)
	}
	if _, err := open(cfg.ControllerURI, "https://other.test/healthz").CaptureActive(t.Context(), query, cfg.ControllerID, "fresh-2"); !errors.Is(err, errMalformedEvidence) {
		t.Fatalf("different public HTTPS endpoint accepted the owner's snapshot: %v", err)
	}
	foreign := query
	foreign.Scope.Address.ProjectID = "another-project"
	if _, err := client.CaptureActive(t.Context(), foreign, cfg.ControllerID, "fresh-3"); !errors.Is(err, errMalformedEvidence) {
		t.Fatalf("different project reached the installed route: %v", err)
	}
	if _, err := open(cfg.ReaderURI, cfg.Endpoint).CaptureActive(t.Context(), query, cfg.ControllerID, "fresh-3"); !errors.Is(err, errOwnerUnavailable) {
		t.Fatalf("passive reader invoked active HTTPS capture: %v", err)
	}
	journal.mu.Lock()
	defer journal.mu.Unlock()
	if journal.captures != 5 || journal.reads != 0 {
		t.Fatalf("unexpected journal calls: captures %d reads %d", journal.captures, journal.reads)
	}
}
