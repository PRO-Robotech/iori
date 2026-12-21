// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

func testReadinessPacket(a Admission, insert string, wait time.Duration) wireRequest {
	packet := testOwnerPacket(readinessPhase)
	milliseconds := int(wait.Milliseconds())
	packet.Primary, packet.InsertLSN, packet.WaitMillis = wirePrimary(a.Primary), insert, &milliseconds
	return packet
}

func TestWALReadinessUsesOnlyThePublication(t *testing.T) {
	a := testAdmission()
	config := testOwnerConfig()
	var reads, samples int
	owner := mustTestOwner(t, config,
		admissionReaderFunc(func(context.Context, string) (Admission, error) {
			reads++
			return a, nil
		}),
		streamObserverFunc(func(ctx context.Context, current Admission) ([]StreamObservation, error) {
			samples++
			return stableTestStream(ctx, current)
		}),
	).(*walOwner)
	// Drive the installed reconciliation path explicitly in this fixture.
	owner.readiness = &ownerReadiness{ctx: t.Context(), changed: make(chan struct{})}
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	read := func(packet wireRequest, want string) {
		t.Helper()
		result := httptest.NewRecorder()
		owner.ServeHTTP(result, testOwnerRequest(t.Context(), state, testOwnerBody(t, packet)))
		reply, err := decodeReadinessResponse(result.Body.Bytes(), packet, config.Profile)
		if result.Code != http.StatusOK || err != nil || reply.Status != want {
			t.Fatalf("readiness HTTP %d, want %q: %s (%v)", result.Code, want, result.Body, err)
		}
	}
	packet := testReadinessPacket(a, "B/10", 0)
	read(packet, primaryUnavailable)
	if reads != 0 || samples != 0 {
		t.Fatalf("empty publication triggered %d reads and %d samples", reads, samples)
	}
	owner.reconcileReadiness(t.Context())
	read(packet, readinessReady)
	read(testReadinessPacket(a, "B/11", 0), durabilityUnavailable)
	wrong := a
	wrong.Primary.Timeline = "0000000B"
	read(testReadinessPacket(wrong, "B/1", 0), primaryUnavailable)
	owner.readiness.publication.observedAt = time.Now().Add(-readinessMaxAge)
	read(packet, primaryUnavailable)
	if reads != 2 || samples != 1 {
		t.Fatalf("publication reads triggered additional observation: %d reads, %d samples", reads, samples)
	}
	if _, ok := owner.verify(t.Context(), testOwnerPacket(openPhase)); !ok || reads != 4 || samples != 2 {
		t.Fatalf("real Open skipped verification: approved=%t, reads=%d, samples=%d", ok, reads, samples)
	}
	if _, ok := owner.verify(t.Context(), testOwnerPacket(confirmPhase)); !ok || reads != 6 || samples != 3 {
		t.Fatalf("real Confirm skipped verification: confirmed=%t, reads=%d, samples=%d", ok, reads, samples)
	}
}

func TestWALReadinessInvalidatesOnRevocationGenerationAndFeedbackLoss(t *testing.T) {
	a := testAdmission()
	var loss bool
	owner := mustTestOwner(t, testOwnerConfig(),
		admissionReaderFunc(func(context.Context, string) (Admission, error) { return a, nil }),
		streamObserverFunc(func(ctx context.Context, current Admission) ([]StreamObservation, error) {
			if loss {
				return nil, errPostgresUnproven
			}
			return stableTestStream(ctx, current)
		}),
	).(*walOwner)
	owner.readiness = &ownerReadiness{ctx: t.Context(), changed: make(chan struct{})}
	packet := testReadinessPacket(a, "B/10", 0)
	want := func(status string) {
		t.Helper()
		if got := owner.readReadiness(t.Context(), packet).Status; got != status {
			t.Fatalf("readiness for generation %d = %q, want %q", a.Generation, got, status)
		}
	}
	owner.reconcileReadiness(t.Context())
	want(readinessReady)
	a.Revision++
	a.Active = false
	// A live verification that sees a revocation invalidates the publication immediately.
	_, _ = owner.readAdmission(t.Context())
	want(primaryUnavailable)
	a.Revision++
	a.Active = true
	owner.reconcileReadiness(t.Context())
	want(primaryUnavailable)
	a.Revision++
	a.Generation++
	owner.reconcileReadiness(t.Context())
	want(readinessReady)
	a.Revision++
	a.Generation++
	_, _ = owner.readAdmission(t.Context())
	want(primaryUnavailable)
	owner.reconcileReadiness(t.Context())
	want(readinessReady)
	loss = true
	owner.reconcileReadiness(t.Context())
	want(primaryUnavailable)
	loss = false
	owner.reconcileReadiness(t.Context())
	want(readinessReady)
	loss = true
	if _, ok := owner.verify(t.Context(), testOwnerPacket(openPhase)); ok {
		t.Fatal("live operation accepted a failed stream observation")
	}
	want(primaryUnavailable)
}

func TestWALReadinessCallerIsPrimaryOrPinnedProxy(t *testing.T) {
	ca := newAuthorityTestCA(t)
	const proxyURI = "spiffe://infra.example/ns/prt-iori/sa/iori-proxy-internal"
	const readerURI = "spiffe://infra.example/ns/prt-iori/sa/iori-controller-to-proxy"
	const planURI = "spiffe://infra.example/ns/prt-iori/sa/iori-workload-plan-owner"
	peer := func(uri string) (*tls.ConnectionState, [sha256.Size]byte) {
		t.Helper()
		cert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", uri)
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return &tls.ConnectionState{
			HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
			VerifiedChains: [][]*x509.Certificate{{leaf, ca.cert}},
		}, sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	}
	proxy, proxyPin := peer(proxyURI)
	wrongPin, _ := peer(proxyURI)
	reader, readerPin := peer(readerURI)
	planOwner, planPin := peer(planURI)
	wrongPlanPin, _ := peer(planURI)
	config := testOwnerConfig()
	config.AllowedCallers = []OwnerCaller{{URI: proxyURI, SPKISHA256: proxyPin, Role: "proxy"},
		{URI: readerURI, SPKISHA256: readerPin, Role: "assignmentController"},
		{URI: planURI, SPKISHA256: planPin, Role: WorkloadPlanCallerRole}}
	handler := mustTestOwner(t, config, admissionReaderFunc(stableTestAdmission), streamObserverFunc(stableTestStream))
	login := testOwnerPacket(openPhase)
	login.Phase = contractOpenPhase
	login.wireContract = wireContract{Contract: store.ContractCLILogin, DatabaseOID: "16401", LoginOID: "16502"}
	for _, peer := range []*tls.ConnectionState{proxy, reader} {
		result := callKindPublication(t, t.Context(), handler, peer, login)
		if result.Code != http.StatusForbidden {
			t.Fatal("only the API may request CLI admission", result.Code)
		}
	}
	for _, contract := range []store.DatabaseContract{store.ContractVaultRoute, store.ContractVaultWorkloadGuard, store.ContractFenceReader, store.ContractProjectionReader, store.ContractWorkloadSnapshot, store.ContractDeploymentAdmission,
		store.ContractJobReceiptWrite, store.ContractJobReceiptRead, store.ContractJobPlan, store.ContractJobPod, store.ContractJobActivation, store.ContractJobMigration} {
		journal := login
		journal.Contract = contract
		for _, peer := range []*tls.ConnectionState{reader, wrongPin} {
			if result := callKindPublication(t, t.Context(), handler, peer, journal); result.Code != http.StatusForbidden {
				t.Fatal("accepted a journal caller without the pinned proxy identity", result.Code)
			}
		}
		if result := callKindPublication(t, t.Context(), handler, proxy, journal); result.Code != http.StatusServiceUnavailable {
			t.Fatal("pinned proxy without a publication must be unavailable", result.Code)
		}
	}
	plan := login
	plan.Contract = store.ContractWorkloadPlan
	for _, caller := range []struct {
		peer *tls.ConnectionState
		want int
	}{
		{reader, http.StatusServiceUnavailable},
		{planOwner, http.StatusServiceUnavailable},
		{proxy, http.StatusForbidden},
		{wrongPlanPin, http.StatusForbidden},
	} {
		if got := callKindPublication(t, t.Context(), handler, caller.peer, plan); got.Code != caller.want {
			t.Fatalf("workload plan contract status = %d, want %d", got.Code, caller.want)
		}
	}
	if got := callKindPublication(t, t.Context(), handler, planOwner, testOwnerPacket(openPhase)); got.Code != http.StatusForbidden {
		t.Fatalf("dedicated workload plan certificate received ordinary WAL approval: %d", got.Code)
	}

	packet := testReadinessPacket(testAdmission(), "B/10", 0)
	for _, tt := range []struct {
		name  string
		state *tls.ConnectionState
		code  int
	}{
		{"proxy", proxy, http.StatusOK},
		{"wrong proxy key", wrongPin, http.StatusForbidden},
		{"different role", reader, http.StatusForbidden},
		{"without TLS", nil, http.StatusForbidden},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reply := httptest.NewRecorder()
			handler.ServeHTTP(reply, testOwnerRequest(t.Context(), tt.state, testOwnerBody(t, packet)))
			if reply.Code != tt.code {
				t.Fatalf("readiness status = %d, want %d", reply.Code, tt.code)
			}
		})
	}
}

func TestWALReadinessClientSeparatesPrimaryAndDurability(t *testing.T) {
	a := testAdmission()
	owner := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(stableTestAdmission), streamObserverFunc(stableTestStream)).(*walOwner)
	owner.readiness = &ownerReadiness{ctx: t.Context(), changed: make(chan struct{})}
	owner.reconcileReadiness(t.Context())
	client := testClient(t, owner.ServeHTTP)
	for _, tt := range []struct {
		name    string
		address string
		insert  string
		primary error
		flush   error
	}{
		{"published", a.Primary.ServerAddress, "B/10", nil, nil},
		{"other primary", "10.1.2.4", "B/10", errApprovalChanged, nil},
		{"unpublished flush", a.Primary.ServerAddress, "B/11", nil, errFlushUnproven},
	} {
		t.Run(tt.name, func(t *testing.T) {
			boundary := store.WALBoundary{Primary: a.Primary, InsertLSN: tt.insert}
			boundary.Primary.ServerAddress = tt.address
			primary, durability := client.ReadWALReadiness(t.Context(), boundary)
			if !errors.Is(primary, tt.primary) || !errors.Is(durability, tt.flush) {
				t.Fatalf("readiness = (%v, %v), want (%v, %v)", primary, durability, tt.primary, tt.flush)
			}
		})
	}
}

func TestWALReadinessWaitsForAutonomousPublication(t *testing.T) {
	a := testAdmission()
	config := testOwnerConfig()
	config.Timeout = maxTimeout
	var samples atomic.Int32
	handler, release, err := NewManagedOwner(t.Context(), config, admissionReaderFunc(stableTestAdmission),
		streamObserverFunc(func(_ context.Context, a Admission) ([]StreamObservation, error) {
			observation := testStreamObservation(a)
			if samples.Add(1) == 1 {
				observation.FlushLSN = "B/F"
			}
			return []StreamObservation{observation}, nil
		}), func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = release() })
	owner := handler.(*walOwner)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for {
		owner.mu.Lock()
		published, changed := owner.readiness.publication.flush, owner.readiness.changed
		owner.mu.Unlock()
		if published != 0 {
			break
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal("controller did not publish without a request")
		}
	}
	packet := testReadinessPacket(a, "B/10", readinessMaxWait)
	if got := owner.readReadiness(ctx, packet); got.Status != readinessReady || samples.Load() != 2 {
		t.Fatalf("readiness = %q after %d observations", got.Status, samples.Load())
	}
}

func TestWALReadinessReleaseJoinsObservationBeforeClosingBackend(t *testing.T) {
	started, canceled, finish, closed := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	finishOnce := sync.OnceFunc(func() { close(finish) })
	handler, release, err := NewManagedOwner(t.Context(), testOwnerConfig(), admissionReaderFunc(stableTestAdmission),
		streamObserverFunc(func(ctx context.Context, _ Admission) ([]StreamObservation, error) {
			close(started)
			<-ctx.Done()
			close(canceled)
			<-finish
			return nil, ctx.Err()
		}), func() error { close(closed); return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { finishOnce(); _ = release() })
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("readiness controller did not start")
	}
	done := make(chan error, 1)
	go func() { done <- release() }()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("release did not cancel the in-flight observation")
	}
	select {
	case <-closed:
		t.Fatal("backend closed while its readiness observation was running")
	default:
	}
	finishOnce()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("release did not complete after the observation exited")
	}
	owner := handler.(*walOwner)
	if got := owner.readReadiness(t.Context(), testReadinessPacket(testAdmission(), "B/10", 0)); got.Status != primaryUnavailable {
		t.Fatalf("stopped owner returned %q", got.Status)
	}
}
