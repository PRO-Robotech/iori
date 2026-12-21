// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

type cliGrantObserver struct {
	streamObserverFunc
	oid             atomic.Uint32
	reconciliations atomic.Int32
}

func (o *cliGrantObserver) observeReadinessStreams(ctx context.Context, a Admission) ([]StreamObservation, error) {
	o.reconciliations.Add(1)
	streams, err := stableTestStream(ctx, a)
	streams[0].CLILoginDatabaseOID = o.oid.Load()
	streams[0].CLILoginObservedAt = streams[0].ObservedAt
	return streams, err
}

func TestCLILoginAdmissionRequiresPublishedDatabaseOnBothCalls(t *testing.T) {
	ctx := t.Context()
	a := kindAddressRefreshTestAdmission()
	reader := admissionReaderFunc(func(context.Context, string) (Admission, error) { return a, nil })
	observer := &cliGrantObserver{streamObserverFunc: stableTestStream}
	engine, release, err := newKindVerificationEngine(ctx, testInstallation, defaultTimeout,
		func(context.Context) (AdmissionReader, StreamObserver, func() error, error) {
			return reader, observer, func() error { return nil }, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = release() })
	engine.readiness = &ownerReadiness{ctx: ctx, changed: make(chan struct{})}
	cfg := testOwnerConfig()
	cfg.Profile = ProfileKindSingleNode
	api := testKindPublicationAPI(t, cfg, engine.answerKindObservation)
	client := testClientForProfile(t, cfg.Profile, api.ServeHTTP)
	if client.ForCLILogin(0) != nil {
		t.Fatal("accepted zero database OID")
	}
	sessions := client.ForCLILogin(16401)
	boundary := store.WALBoundary{Primary: a.Primary, InsertLSN: "A/FFFFFFF0"}
	denied := func(reason string) {
		t.Helper()
		before := observer.reconciliations.Load()
		if _, err := sessions.Open(ctx, a.Primary); err == nil {
			t.Fatalf("opened CLI sessions with %s", reason)
		}
		if observer.reconciliations.Load() != before {
			t.Fatal("request triggered a catalog observation")
		}
		if _, err := client.Open(ctx, a.Primary); err != nil {
			t.Fatalf("ordinary WAL failed with %s: %v", reason, err)
		}
	}
	publish := func(oid uint32) {
		t.Helper()
		observer.oid.Store(oid)
		engine.reconcileReadiness(ctx)
		if engine.readiness.publication.admission != a {
			t.Fatal("ordinary WAL publication unavailable")
		}
	}
	open := func() store.WALApproval {
		t.Helper()
		approval, err := sessions.Open(ctx, a.Primary)
		if err != nil {
			t.Fatalf("open CLI session: %v", err)
		}
		return approval
	}
	denied("no publication")
	publish(0)
	denied("migration pending")
	publish(16402)
	denied("another database")
	publish(16401)
	approval := open()
	if err := sessions.Confirm(ctx, approval, boundary); err != nil {
		t.Fatal(err)
	}
	publish(0)
	if err := sessions.Confirm(ctx, approval, boundary); err == nil {
		t.Fatal("confirmed after grant withdrawal")
	}
	publish(16401)
	engine.mu.Lock()
	// The CNPG placement check finished now, after the earlier ACL snapshot expired.
	engine.readiness.publication.cliLoginObservedAt = time.Now().Add(-readinessMaxAge)
	engine.readiness.publication.observedAt = time.Now()
	engine.mu.Unlock()
	denied("stale grants and a fresh WAL sample")
	publish(16401)
	engine.mu.Lock()
	engine.readiness.publication.cliLoginObservedAt = time.Time{}
	engine.mu.Unlock()
	denied("no catalog timestamp")
	publish(16401)
	engine.mu.Lock()
	engine.readiness.publication.cliLoginObservedAt = engine.readiness.publication.observedAt.Add(time.Millisecond)
	engine.mu.Unlock()
	denied("catalog timestamp after WAL recheck")
	publish(16401)
	engine.mu.Lock()
	engine.readiness.publication.primary.Timeline = "00000035"
	engine.mu.Unlock()
	denied("another primary")
	publish(16401)
	engine.mu.Lock()
	engine.readiness.publication.admission.Generation++
	engine.mu.Unlock()
	denied("another generation")
	publish(16401)
	if err := sessions.Confirm(ctx, open(), boundary); err != nil {
		t.Fatalf("restored CLI grant: %v", err)
	}
}

func TestCLILoginAdmissionWireScope(t *testing.T) {
	packet := testOwnerPacket(openPhase)
	packet.Phase, packet.DatabaseOID = cliOpenPhase, "16401"
	accept := func(p wireRequest, want bool) {
		t.Helper()
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := decodeWALRequestFields(raw); ok != want {
			t.Fatalf("accepted=%t for phase %q and OID %q", ok, p.Phase, p.DatabaseOID)
		}
	}
	accept(packet, true)
	for _, oid := range []string{"", "0", "016401", "4294967296", "-1", "1.2"} {
		bad := packet
		bad.DatabaseOID = oid
		accept(bad, false)
	}
	for _, phase := range []string{openPhase, confirmPhase, readinessPhase, cliConfirmPhase} {
		bad := packet
		bad.Phase = phase
		accept(bad, false)
	}
	now := time.Now()
	reply := wireResponse{DatabaseOID: packet.DatabaseOID, CLILoginObservedAt: now.UTC().Format(time.RFC3339Nano)}
	if !reply.matchesCLILogin(packet, now) {
		t.Fatal("current grant rejected")
	}
	if reply.matchesCLILogin(packet, now.Add(readinessMaxAge)) || reply.matchesCLILogin(packet, now.Add(-time.Second)) ||
		reply.matchesCLILogin(testOwnerPacket(openPhase), now) {
		t.Fatal("stale, future, or unrelated grant accepted")
	}
	reply.DatabaseOID = "16402"
	if reply.matchesCLILogin(packet, now) {
		t.Fatal("response accepted another database")
	}
	owner := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(stableTestAdmission), streamObserverFunc(stableTestStream))
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		owner.ServeHTTP(w, r)
	})
	if _, err := client.ForCLILogin(16401).Open(t.Context(), testPrimary()); err == nil {
		t.Fatal("ordinary owner without readiness granted CLI access")
	}
}
