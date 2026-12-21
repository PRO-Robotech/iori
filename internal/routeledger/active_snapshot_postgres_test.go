// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/routeprobe"
	"github.com/PRO-Robotech/iori/internal/testpostgres"
)

const activeTestComponent = "web"

func TestActiveRoutePostgres(t *testing.T) {
	admin, edgeConfig := routeLedgerTestConfig(t)
	wal := new(routeLedgerTestWAL)
	edge := openRouteLedgerForTest(t, edgeConfig, wal)
	ctx := t.Context()
	scope := routeLedgerTestScope("active")
	first := Fence{Generation: 1, Revision: 1, ControllerID: "controller-a", TargetsDigest: routeLedgerTestDigest("a")}
	second := first
	second.Revision++
	oldBackend := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "a-old"}
	newBackend := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "b-new"}
	nextBackend := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "c-next"}
	query := ActiveQuery{Scope: scope, Generation: second.Generation, Revision: second.Revision,
		TargetsDigest: second.TargetsDigest, ComponentID: activeTestComponent}

	probe, endpoint, listener := activeHTTPSForTest(t, edge, scope)
	reader := routeLedgerObserverLoginForTest(t, admin, edgeConfig, "active_reader", scope, nil, "iori_route_active_reader")
	collector := routeLedgerObserverLoginForTest(t, admin, edgeConfig, "active_collector", scope, &second.ControllerID, "iori_route_active_collector")
	cfg := ActiveStoreConfig{Scope: scope, ComponentID: activeTestComponent, Endpoint: endpoint,
		ControllerID: second.ControllerID, Probe: probe}
	checkReader := testpostgres.TraceAdmission(t, reader)
	checkCollector := testpostgres.TraceAdmission(t, collector)
	owner, err := OpenActive(ctx, reader, collector, wal, cfg)
	if err != nil {
		t.Fatalf("open active route: %v", err)
	}
	t.Cleanup(owner.Close)
	checkReader()
	checkCollector()

	activateRouteLedgerForTest(t, edge, scope, first)
	oldInstance, _ := requireActivePublication(t, edge, scope, first, "publish-old", oldBackend)
	held := routeLedgerAdmitForTest(t, edge, scope, first, "hold-old", oldBackend)
	activateRouteLedgerForTest(t, edge, scope, second)
	newInstance, version := requireActivePublication(t, edge, scope, second, "publish-new", newBackend)

	proof, err := owner.CaptureActive(ctx, query, "proof", second.ControllerID)
	if err != nil {
		t.Fatalf("capture real TLS proof: %v", err)
	}
	wantDestinations := []ActiveDestination{
		{Destination: Destination{Backend: oldBackend, InFlight: 1}, Instance: oldInstance},
		{Destination: Destination{Backend: newBackend, Accepting: true}, Instance: newInstance},
	}
	if proof.Query != query || proof.Endpoint != endpoint || proof.SnapshotID != "proof" ||
		proof.EdgeVersion != version || !reflect.DeepEqual(proof.Destinations, wantDestinations) ||
		proof.Probe.Claim.Fence != second || proof.Probe.Claim.Backend != newBackend ||
		proof.Probe.Outcome.Status != http.StatusOK || proof.Probe.Outcome.StartedAt.Before(proof.ValidFrom) ||
		proof.Probe.Outcome.CompletedAt.After(proof.MeasuredAt) || listener.calls.Load() != 1 {
		t.Fatalf("active proof = %+v, want version %d, destinations %+v and one successful probe", proof, version, wantDestinations)
	}
	savedHTTP, err := edge.LookupHTTP(ctx, scope, proof.Probe.Claim.RequestID)
	if err != nil || savedHTTP != proof.Probe || savedHTTP != *listener.last.Load() {
		t.Fatalf("persisted HTTP evidence = %+v, want %+v: %v", savedHTTP, proof.Probe, err)
	}
	replay, err := owner.CaptureActive(ctx, query, proof.SnapshotID, second.ControllerID)
	if err != nil || !reflect.DeepEqual(replay, proof) || listener.calls.Load() != 1 {
		t.Fatalf("snapshot replay = %+v, want same proof with no second HTTPS exchange: %v", replay, err)
	}

	wal.denyConfirm.Store(true)
	unconfirmed, err := owner.CaptureActive(ctx, query, "unconfirmed", second.ControllerID)
	wal.denyConfirm.Store(false)
	if !errors.Is(err, ErrUnavailable) || unconfirmed.SnapshotID != "" || listener.calls.Load() != 1 {
		t.Fatalf("unconfirmed start yielded %+v with %d HTTPS exchanges: %v", unconfirmed, listener.calls.Load(), err)
	}
	var oldStart time.Time
	if err := admin.QueryRow(ctx, `SELECT valid_from FROM ONLY iori_route.active_starts WHERE snapshot_id = 'unconfirmed'`).Scan(&oldStart); err != nil {
		t.Fatal(err)
	}
	wal.newGeneration.Store(true)
	newLine, err := owner.CaptureActive(ctx, query, "unconfirmed", second.ControllerID)
	if err != nil || !newLine.ValidFrom.After(oldStart) || listener.calls.Load() != 2 {
		t.Fatalf("retry on a new WAL approval inherited the earlier interval %s: %+v, %v", oldStart, newLine, err)
	}
	testConcurrentActiveCapture(t, owner, listener, query)

	listener.behavior.Store(&activeHTTPSBehavior{recordedStatus: http.StatusAccepted})
	assertActiveCaptureRejected(t, owner, query, "wrong-status", ErrUnavailable)
	if listener.calls.Load() != 5 || listener.last.Load().Outcome.Status != http.StatusAccepted {
		t.Fatal("the mismatch case did not complete an ordinary 200 response with its distinct recorded status")
	}
	const otherNonce = "a17bf4a4-9950-4dc1-a99d-fca9419378ec"
	listener.behavior.Store(&activeHTTPSBehavior{recordedNonce: otherNonce})
	assertActiveCaptureRejected(t, owner, query, "substitute-receipt", ErrUnavailable)
	if listener.calls.Load() != 6 || listener.last.Load().Outcome.ProbeNonce != otherNonce {
		t.Fatal("the substitution case did not attest a different same-window exchange")
	}

	listener.behavior.Store(&activeHTTPSBehavior{afterAdmit: func(ctx context.Context) error {
		_, _, err := publishActiveForTest(ctx, edge, scope, second, "publish-next", nextBackend)
		return err
	}})
	assertActiveCaptureRejected(t, owner, query, "cutover", ErrStale)
	if listener.calls.Load() != 7 || listener.last.Load().Claim.Backend != newBackend ||
		routeLedgerSnapshotForTest(t, edge, scope).EdgeVersion <= version {
		t.Fatal("the route did not change during the HTTPS exchange")
	}
	listener.behavior.Store(nil)
	cutoverProof, err := owner.CaptureActive(ctx, query, "cutover", second.ControllerID)
	if err != nil || cutoverProof.Probe.Claim.Backend != nextBackend || cutoverProof.EdgeVersion <= version || listener.calls.Load() != 8 {
		t.Fatalf("retry under the new composition = %+v: %v", cutoverProof, err)
	}

	if err := edge.Finish(ctx, scope, held); err != nil {
		t.Fatalf("complete historical admission: %v", err)
	}
	legacy := Backend{ClusterID: "cluster-a", NamespaceUID: "namespace-a", PodUID: "legacy"}
	routeLedgerSwitchForTest(t, edge, scope, second, "legacy-pool", []Backend{legacy})
	assertActiveCaptureRejected(t, owner, query, "legacy-pool", ErrUnavailable)
	if listener.calls.Load() != 8 {
		t.Fatal("a legacy current pool reached the HTTPS probe")
	}
	routeLedgerAdmitForTest(t, edge, scope, second, "hold-legacy", legacy)
	requireActivePublication(t, edge, scope, second, "publish-after-legacy", nextBackend)
	assertActiveCaptureRejected(t, owner, query, "legacy-draining", ErrUnavailable)
	if listener.calls.Load() != 9 || listener.last.Load().Claim.Backend != nextBackend {
		t.Fatal("the legacy draining check did not make an ordinary successful request to the new pool")
	}

	readOnly := cfg
	readOnly.ControllerID, readOnly.Probe = "", nil
	history, err := OpenActive(ctx, reader, nil, wal, readOnly)
	if err != nil {
		t.Fatalf("open read-only active history: %v", err)
	}
	t.Cleanup(history.Close)
	assertActiveCaptureRejected(t, history, query, "read-only", ErrStale)
	olderQuery := query
	olderQuery.Revision = first.Revision
	lookups := []ActiveLookup{
		{Query: query, SnapshotID: proof.SnapshotID},
		{Query: olderQuery, SnapshotID: proof.SnapshotID},
		{Query: query, SnapshotID: "wrong-status"},
		{Query: query, SnapshotID: "legacy-draining"},
		{Query: query, SnapshotID: cutoverProof.SnapshotID},
	}
	results, err := history.ReadActive(ctx, lookups)
	wantHistory := []*ActiveSnapshot{&proof, nil, nil, nil, &cutoverProof}
	if err != nil || !reflect.DeepEqual(results, wantHistory) {
		t.Fatalf("historical reads after the route changed = %+v, want %+v: %v", results, wantHistory, err)
	}

	t.Run("roles and scope", func(t *testing.T) {
		testActiveSnapshotRoles(t, owner, edgeConfig, reader, collector, wal, cfg, query)
	})

	// The pre-provenance binary updated these columns and left any new
	// pool_command_id column untouched. It must leave an operable ledger.
	_, err = transact(ctx, edge, scope, func(tx pgx.Tx, key routeKey) (struct{}, error) {
		_, err := tx.Exec(ctx, `UPDATE ONLY iori_route.routes SET pool = '[]', removed_at_revision = 2,
			withdrawn_fence_revision = 2, edge_version = edge_version + 1 WHERE scope_key = $1`, key.id)
		return struct{}{}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	state := routeLedgerSnapshotForTest(t, edge, scope)
	if state.RemovedAtRevision != 2 || len(state.Destinations) != 1 || state.Destinations[0].Accepting {
		t.Fatalf("legacy withdrawal left an unusable or open ledger: %+v", state)
	}
}

func testConcurrentActiveCapture(t *testing.T, owner *ActiveStore, listener *activeHTTPSFixture, query ActiveQuery) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	probing := make(chan struct{}, 2)
	release := make(chan struct{})
	listener.behavior.Store(&activeHTTPSBehavior{afterAdmit: func(ctx context.Context) error {
		probing <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}})
	type result struct {
		snapshot ActiveSnapshot
		err      error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			snapshot, err := owner.CaptureActive(ctx, query, "concurrent-exact", owner.controllerID)
			results <- result{snapshot, err}
		}()
	}
	for range 2 {
		select {
		case <-probing:
		case <-ctx.Done():
			t.Fatal("did not observe both ordinary HTTPS probes")
		}
	}
	close(release)
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || !reflect.DeepEqual(first.snapshot, second.snapshot) {
		t.Fatalf("concurrent captures did not recover one winner: %+v vs %+v", first, second)
	}
}

func assertActiveCaptureRejected(t *testing.T, owner *ActiveStore, query ActiveQuery, id string, want error) {
	t.Helper()
	controller := owner.controllerID
	if controller == "" {
		controller = "controller-a"
	}
	got, err := owner.CaptureActive(t.Context(), query, id, controller)
	if got.SnapshotID != "" || !errors.Is(err, want) {
		t.Fatalf("capture %q = %+v, %v, want %v", id, got, err, want)
	}
}

func testActiveSnapshotRoles(t *testing.T, owner *ActiveStore, edge, reader, collector *pgxpool.Config,
	wal *routeLedgerTestWAL, cfg ActiveStoreConfig, query ActiveQuery) {
	t.Helper()
	foreign := cfg
	foreign.Scope = routeLedgerTestScope("active-foreign")
	otherController := cfg
	otherController.ControllerID = "controller-b"
	for _, tc := range []struct {
		name              string
		reader, collector *pgxpool.Config
		cfg               ActiveStoreConfig
	}{
		{name: "edge reader", reader: edge, collector: collector, cfg: cfg},
		{name: "edge collector", reader: reader, collector: edge, cfg: cfg},
		{name: "collector as reader", reader: collector, collector: edge, cfg: cfg},
		{name: "same role", reader: reader, collector: reader, cfg: cfg},
		{name: "foreign scope", reader: reader, collector: collector, cfg: foreign},
		{name: "foreign controller", reader: reader, collector: collector, cfg: otherController},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opened, err := OpenActive(t.Context(), tc.reader, tc.collector, wal, tc.cfg)
			if err == nil || opened != nil {
				if opened != nil {
					opened.Close()
				}
				t.Fatalf("opened active route under incompatible role or scope: %v", err)
			}
		})
	}
	query.Scope = foreign.Scope
	assertActiveCaptureRejected(t, owner, query, "foreign", ErrInvalid)
	if got, err := owner.ReadActive(t.Context(), []ActiveLookup{{Query: query, SnapshotID: "proof"}}); got != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("foreign lookup returned %+v, %v", got, err)
	}
	for name, role := range map[string]*pgxpool.Pool{"reader": owner.reader, "collector": owner.capture} {
		for _, table := range []string{"active_starts", "active_snapshots", "requests", "commands", "snapshot_access"} {
			_, err := role.Exec(t.Context(), "SELECT 1 FROM ONLY iori_route."+table+" WHERE false")
			requireSnapshotSQLDenied(t, name+" raw read of "+table, err)
		}
	}
}

func requireActivePublication(t *testing.T, edge *Store, scope Scope, fence Fence, commandID string, backend Backend) (RouteInstance, int64) {
	t.Helper()
	instance, version, err := publishActiveForTest(t.Context(), edge, scope, fence, commandID, backend)
	if err != nil {
		t.Fatalf("publish %q: %v", commandID, err)
	}
	return instance, version
}

func publishActiveForTest(ctx context.Context, edge *Store, scope Scope, fence Fence, commandID string, backend Backend) (RouteInstance, int64, error) {
	instance := RouteInstance{Backend: backend, Generation: fence.Generation, Revision: fence.Revision,
		ImageDigest: routeLedgerTestDigest("c"), RuntimeImageDigest: routeLedgerTestDigest("d"),
		AppliedFingerprint: routeLedgerTestDigest("e")}
	version, err := transact(ctx, edge, scope, func(tx pgx.Tx, key routeKey) (int64, error) {
		state, err := lockRoute(ctx, tx, key)
		if err != nil {
			return 0, err
		}
		if state.Fence != fence || !state.Open {
			return 0, ErrStale
		}
		var observedAt time.Time
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&observedAt); err != nil {
			return 0, err
		}
		change := poolChange{Fence: fence, ExpectedVersion: state.EdgeVersion, Pool: []Backend{backend}}
		intent, _, err := hashedJSON(string(switchPool), change)
		if err != nil {
			return 0, err
		}
		component := activeTestComponent
		if fence.Revision == 1 {
			component = "old-web"
		}
		evidence := &PoolEvidence{TargetID: "workloads", ComponentID: component, SnapshotID: "workload-" + commandID,
			ObservedAt: observedAt.UTC().Truncate(time.Microsecond), Instances: []RouteInstance{instance}}
		return edge.writePoolChange(ctx, tx, key, scope, commandID, intent, switchPool, state, change, evidence, edge.declarations.AuthorizeRoute)
	})
	return instance, version, err
}

type activeHTTPSFixture struct {
	calls    atomic.Int32
	last     atomic.Pointer[RecordedHTTP]
	behavior atomic.Pointer[activeHTTPSBehavior]
}

type activeHTTPSBehavior struct {
	recordedStatus int
	recordedNonce  string
	afterAdmit     func(context.Context) error
}

func activeHTTPSForTest(t *testing.T, edge *Store, scope Scope) (*routeprobe.Client, string, *activeHTTPSFixture) {
	t.Helper()
	const host, path = "iori.localhost", "/application/health"
	addresses, err := net.DefaultResolver.LookupIPAddr(t.Context(), host)
	if err != nil || len(addresses) == 0 {
		t.Fatalf("isolated TLS fixture requires a loopback resolver for %s: %v", host, err)
	}
	for _, address := range addresses {
		if !address.IP.IsLoopback() {
			t.Fatalf("TLS fixture requires loopback DNS for %s: %s", host, address)
		}
	}
	cert, roots := activeHTTPSCertificate(t, host)
	fixture := new(activeHTTPSFixture)
	server := httptest.NewUnstartedServer(nil)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		_ = server.Listener.Close()
		t.Fatal(err)
	}
	authority := net.JoinHostPort(host, port)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startedAt := time.Now().UTC().Truncate(time.Microsecond)
		nonce := r.Header.Get(routeprobe.NonceHeader)
		if r.Method != http.MethodGet || r.Host != authority || r.URL.RequestURI() != path ||
			r.TLS.ServerName != host || r.TLS.Version != tls.VersionTLS13 ||
			!routeprobe.ValidNonce(nonce) ||
			r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-Host") != "" {
			t.Errorf("unexpected health probe: %s %s", r.Method, r.URL.RequestURI())
			http.Error(w, "invalid health request", http.StatusBadRequest)
			return
		}
		w.Header().Set(routeprobe.NonceHeader, nonce)
		behavior := fixture.behavior.Load()
		requestID := uuid.NewString()
		claim, err := edge.Admit(r.Context(), scope, requestID)
		if err != nil {
			t.Errorf("admit HTTPS probe: %v", err)
			http.Error(w, "admission unavailable", http.StatusServiceUnavailable)
			return
		}
		recordedStatus, recordedNonce := http.StatusOK, nonce
		if behavior != nil {
			if behavior.recordedStatus != 0 {
				recordedStatus = behavior.recordedStatus
			}
			if behavior.recordedNonce != "" {
				recordedNonce = behavior.recordedNonce
			}
			if behavior.afterAdmit != nil {
				if err := behavior.afterAdmit(r.Context()); err != nil {
					t.Errorf("change pool during HTTPS probe: %v", err)
					http.Error(w, "pool unavailable", http.StatusServiceUnavailable)
					return
				}
			}
		}
		outcome := HTTPOutcome{StartedAt: startedAt, CompletedAt: time.Now().UTC().Truncate(time.Microsecond),
			Status: recordedStatus, SandboxID: strings.Repeat("a", 64), ContainerID: strings.Repeat("b", 64),
			ProbeNonce: recordedNonce, ProbePath: r.URL.EscapedPath()}
		if err := edge.CompleteHTTP(r.Context(), scope, claim, outcome); err != nil {
			t.Errorf("complete HTTPS probe: %v", err)
			http.Error(w, "completion unavailable", http.StatusServiceUnavailable)
			return
		}
		fixture.last.Store(&RecordedHTTP{Claim: claim, Outcome: outcome})
		fixture.calls.Add(1)
		w.Header().Set("Iori-Request-Id", requestID)
		_, _ = io.WriteString(w, "healthy")
	})
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	endpoint := "https://" + authority + path
	client, err := routeprobe.New(endpoint, roots)
	if err != nil {
		t.Fatal(err)
	}
	return client, endpoint, fixture
}

func activeHTTPSCertificate(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	now := time.Now()
	caPublic, caPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, root, root, caPublic, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		DNSNames: []string{host}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, public, caPrivate)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}, roots
}
