//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type walInstallationFixture struct {
	active  atomic.Bool
	reads   atomic.Int64
	primary store.Primary
}

func (f *walInstallationFixture) CurrentAdmission(ctx context.Context, id string) (walauthority.Admission, error) {
	f.reads.Add(1)
	a := walauthority.Admission{InstallationID: id, Revision: 1, Generation: 23, Active: true,
		Profile: walauthority.ProfileKindSingleNode, Primary: f.primary, PrimaryPeerIdentity: "primary-peer",
		Standby: walauthority.StandbyAdmission{ApplicationName: "iori-postgres-2", Channel: "_cnpg_iori_postgres_2", PeerIdentity: "standby-peer"},
	}
	if !f.active.Load() {
		a.Active, a.Revision = false, 2
	}
	return a, ctx.Err()
}

func (f *walInstallationFixture) ObserveStreams(ctx context.Context, a walauthority.Admission) ([]walauthority.StreamObservation, error) {
	stamp := time.Now()
	return []walauthority.StreamObservation{{
		Grants: walauthority.DatabaseGrants{
			// Grant ordering is not a wire contract.
			{Contract: store.ContractAPIRuntime, DatabaseOID: 16401, LoginOID: 16502, ObservedAt: stamp},
			{Contract: store.ContractAPIReport, DatabaseOID: 16401, LoginOID: 16518, ObservedAt: stamp},
			{Contract: store.ContractJobPod, DatabaseOID: 16401, LoginOID: 16513, ObservedAt: stamp},
			{Contract: store.ContractJobActivation, DatabaseOID: 16401, LoginOID: 16514, ObservedAt: stamp},
			{Contract: store.ContractJobMigration, DatabaseOID: 16401, LoginOID: 16515, ObservedAt: stamp},
			{Contract: store.ContractJobOutcome, DatabaseOID: 16401, LoginOID: 16516, ObservedAt: stamp},
			{Contract: store.ContractJobMigrationReader, DatabaseOID: 16401, LoginOID: 16517, ObservedAt: stamp},
			{Contract: store.ContractBindingLease, DatabaseOID: 16401, LoginOID: 16512, ObservedAt: stamp},
			{Contract: store.ContractCLILogin, DatabaseOID: 16401, LoginOID: 16502, ObservedAt: stamp},
			{Contract: store.ContractFenceReader, DatabaseOID: 16401, LoginOID: 16503, ObservedAt: stamp},
			{Contract: store.ContractVaultRoute, DatabaseOID: 16401, LoginOID: 16504, ObservedAt: stamp},
			{Contract: store.ContractVaultWorkloadGuard, DatabaseOID: 16401, LoginOID: 16505, ObservedAt: stamp},
			{Contract: store.ContractProjectionReader, DatabaseOID: 16401, LoginOID: 16506, ObservedAt: stamp},
			{Contract: store.ContractWorkloadSnapshot, DatabaseOID: 16401, LoginOID: 16507, ObservedAt: stamp},
			{Contract: store.ContractDeploymentAdmission, DatabaseOID: 16401, LoginOID: 16503, ObservedAt: stamp},
			{Contract: store.ContractJobReceiptWrite, DatabaseOID: 16401, LoginOID: 16509, ObservedAt: stamp},
			{Contract: store.ContractJobReceiptRead, DatabaseOID: 16401, LoginOID: 16510, ObservedAt: stamp},
			{Contract: store.ContractJobPlan, DatabaseOID: 16401, LoginOID: 16511, ObservedAt: stamp},
		},
		ObservedAt: stamp, Generation: a.Generation, Primary: a.Primary, PrimaryPeerIdentity: a.PrimaryPeerIdentity,
		StandbyPeerIdentity: a.Standby.PeerIdentity, ApplicationName: a.Standby.ApplicationName, Channel: a.Standby.Channel,
		SystemIdentifier: a.Primary.SystemIdentifier, Timeline: a.Primary.Timeline, FlushLSN: "B/10",
	}}, ctx.Err()
}

func TestWALPublicationThroughEnrolledController(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	proxy := effectTestCertificate(t, dir, ca, caKey, "proxy", installationProxyServerURI, x509.ExtKeyUsageServerAuth, 805,
		"iori-wal-owner.prt-iori.svc.cluster.local")
	controller := effectTestCertificate(t, dir, ca, caKey, "controller", installationControllerProxyURI, x509.ExtKeyUsageClientAuth, 806)
	peer, err := loadWALObservationEndpoint(controller, proxy.CertificateFile)
	if err != nil || peer.Origin != installationProxyWALOrigin || peer.Path != walObservationPath ||
		peer.PeerURI != installationProxyServerURI || peer.ReadClientCertificate == nil {
		t.Fatalf("invalid controller transport: %v", err)
	}
	clientPin := sha256.Sum256(peer.ClientCertificate.Leaf.RawSubjectPublicKeyInfo)
	proxyPair := orderAdmissionTestClientPair(t, dir, ca, caKey, "internal", installationProxyInternalURI, 808)
	proxyLeaf, err := x509.ParseCertificate(proxyPair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	proxyPin := sha256.Sum256(proxyLeaf.RawSubjectPublicKeyInfo)
	const signerURI = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-openbao-binding-lease"
	signerPair := orderAdmissionTestClientPair(t, dir, ca, caKey, "lease", signerURI, 809)
	signerLeaf, err := x509.ParseCertificate(signerPair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	signerPin := sha256.Sum256(signerLeaf.RawSubjectPublicKeyInfo)
	migrationPair := orderAdmissionTestClientPair(t, dir, ca, caKey, "migration", walauthority.MigrationStageIssuerURI, 810)
	migrationLeaf, err := x509.ParseCertificate(migrationPair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	migrationPin := sha256.Sum256(migrationLeaf.RawSubjectPublicKeyInfo)
	raw := fmt.Sprintf(`{"version":1,"installationId":"iori-mvp","profile":"kind-single-node","timeout":"3s",
		"controllerObservations":true,"callerUri":%q,
		"listen":{"address":":10443","certificateFile":%q,"keyFile":%q,"clientCAFile":%q},
		"allowedCallers":{"assignmentController":{"uri":%q,"spkiSha256":"%x"},"proxy":{"uri":%q,"spkiSha256":"%x"},
			"leaseSigner":{"uri":%q,"spkiSha256":"%x"},
			"migrationStageIssuer":{"uri":%q,"spkiSha256":"%x"}}}`,
		installationAPIProxyURI, proxy.CertificateFile, proxy.KeyFile, ca, installationControllerProxyURI, clientPin, installationProxyInternalURI, proxyPin, signerURI, signerPin,
		walauthority.MigrationStageIssuerURI, migrationPin)
	ctx, stop := context.WithTimeout(t.Context(), 12*time.Second)
	defer stop()
	path := writeFile(t, dir, "api.json", []byte(raw), 0600)
	if _, _, err := OpenWALOwner(ctx, path); err == nil {
		t.Fatal("standalone controller accepted a publication-only listener")
	}
	server, release, err := OpenWALPublication(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if server.TLSConfig.MinVersion != tls.VersionTLS13 || server.TLSConfig.GetCertificate == nil ||
		len(server.TLSConfig.Certificates) != 0 || !server.TLSConfig.SessionTicketsDisabled {
		t.Fatal("expected rotating, pinned server identity")
	}
	socket := effectTestListener(t)
	effectTestServe(t, server, socket)
	peer.Origin = "https://" + socket.Addr().String()
	api := orderAdmissionTestClientPair(t, dir, ca, caKey, "api", installationAPIProxyURI, 807)
	clientConfig := walauthority.Config{
		InstallationID: "iori-mvp", Profile: walauthority.ProfileKindSingleNode, Origin: peer.Origin,
		PeerURI: peer.PeerURI, PeerSPKISHA256: peer.PeerSPKISHA256, RootCAs: peer.RootCAs, ClientCertificate: api, Timeout: 2 * time.Second,
	}
	client, err := walauthority.New(clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	clientConfig.ClientCertificate = proxyPair
	journals, err := walauthority.New(clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	clientConfig.ClientCertificate = signerPair
	leases, err := walauthority.New(clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	clientConfig.ClientCertificate = migrationPair
	migration, err := walauthority.New(clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &walInstallationFixture{primary: store.Primary{
		NodeName: "iori-postgres-1", SystemIdentifier: "17883400170142569411", Timeline: "0000000A", ServerAddress: "10.1.2.3",
		SynchronousStandbyNames: `FIRST 1 ("iori-postgres-2")`, FSYNC: true, FullPageWrites: true,
	}}
	fixture.active.Store(true)
	live, cancel := context.WithCancel(ctx)
	defer cancel()
	observe, closeBackend, err := walauthority.NewKindObservationController(live, "iori-mvp", walObservationTimeout,
		func(context.Context) (walauthority.AdmissionReader, walauthority.StreamObserver, func() error, error) {
			return fixture, fixture, func() error { return nil }, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ownerhttp.RunObserver(live, peer, 2, observe) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("worker shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("worker failed to stop")
		}
		if err := closeBackend(); err != nil {
			t.Error(err)
		}
	}()
	approval, err := client.Open(ctx, fixture.primary)
	if err != nil || approval.Generation != 23 || fixture.reads.Load() < 2 {
		t.Fatalf("WAL admission through controller failed: reads=%d err=%v", fixture.reads.Load(), err)
	}
	boundary := store.WALBoundary{Primary: fixture.primary, InsertLSN: "A/FFFFFFF0"}
	if err := client.Confirm(ctx, approval, boundary); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	sessions := client.ForDatabaseContract(store.ContractCLILogin, 16401, 16502)
	sessionApproval, err := sessions.Open(ctx, fixture.primary)
	if err != nil || sessionApproval.Generation != approval.Generation {
		t.Fatalf("CLI admission through the enrolled controller: %v", err)
	}
	if err := sessions.Confirm(ctx, sessionApproval, store.WALBoundary{Primary: fixture.primary, InsertLSN: "B/10"}); err != nil {
		t.Fatalf("confirm CLI admission: %v", err)
	}
	if _, err := client.ForDatabaseContract(store.ContractCLILogin, 16402, 16502).Open(ctx, fixture.primary); err == nil {
		t.Fatal("accepted CLI admission for another database")
	}
	if err := client.Confirm(ctx, approval, boundary); err != nil {
		t.Fatalf("ordinary WAL affected by CLI denial: %v", err)
	}
	if _, err := journals.ForDatabaseContract(store.ContractCLILogin, 16401, 16502).Open(ctx, fixture.primary); err == nil {
		t.Fatal("proxy used the API login contract")
	}
	for contract, login := range map[store.DatabaseContract]uint32{
		store.ContractFenceReader: 16503, store.ContractVaultRoute: 16504,
		store.ContractVaultWorkloadGuard: 16505, store.ContractProjectionReader: 16506,
		store.ContractWorkloadSnapshot: 16507, store.ContractDeploymentAdmission: 16503,
		store.ContractJobReceiptWrite: 16509, store.ContractJobReceiptRead: 16510, store.ContractJobPlan: 16511,
		store.ContractJobPod: 16513, store.ContractJobActivation: 16514, store.ContractJobMigration: 16515,
	} {
		journal := journals.ForDatabaseContract(contract, 16401, login)
		authorized, err := journal.Open(ctx, fixture.primary)
		if err != nil {
			t.Fatalf("proxy %s open: %v", contract, err)
		}
		if err := journal.Confirm(ctx, authorized, boundary); err != nil {
			t.Fatalf("proxy %s confirm: %v", contract, err)
		}
		if !errors.Is(journal.Confirm(ctx, approval, boundary), store.ErrWALSampleIneligible) ||
			!errors.Is(client.Confirm(ctx, authorized, boundary), store.ErrWALSampleIneligible) ||
			!errors.Is(sessions.Confirm(ctx, authorized, boundary), store.ErrWALSampleIneligible) {
			t.Fatalf("reused %s approval across contracts", contract)
		}
		if contract == store.ContractDeploymentAdmission {
			fence := journals.ForDatabaseContract(store.ContractFenceReader, 16401, login)
			if !errors.Is(fence.Confirm(ctx, authorized, boundary), store.ErrWALSampleIneligible) {
				t.Fatal("reused approval with same PostgreSQL login for a different journal")
			}
		}
		different := journals.ForDatabaseContract(contract, 16401, login-1)
		if _, err := different.Open(ctx, fixture.primary); err == nil {
			t.Fatalf("%s used another login", contract)
		}
		if err := different.Confirm(ctx, authorized, boundary); err == nil {
			t.Fatalf("%s confirmed another login", contract)
		}
		if _, err := client.ForDatabaseContract(contract, 16401, login).Open(ctx, fixture.primary); err == nil {
			t.Fatalf("primary API used proxy contract %s", contract)
		}
	}
	for _, grant := range []struct {
		contract store.DatabaseContract
		login    uint32
		caller   *walauthority.Client
	}{
		{store.ContractAPIRuntime, 16502, client},
		{store.ContractAPIReport, 16518, client},
		{store.ContractBindingLease, 16512, leases},
		{store.ContractJobOutcome, 16516, client},
		{store.ContractJobMigrationReader, 16517, migration},
	} {
		authority := grant.caller.ForDatabaseContract(grant.contract, 16401, grant.login)
		isAPI := grant.contract == store.ContractAPIRuntime || grant.contract == store.ContractAPIReport
		if isAPI {
			if primary, flush := authority.(store.WALReadiness).ReadWALReadiness(ctx, boundary); primary != nil || flush != nil {
				t.Fatalf("read published %s: primary=%v, flush=%v", grant.contract, primary, flush)
			}
			lookup := authority.(interface {
				ReadDatabaseGrant(context.Context, store.WALBoundary) (time.Time, error)
			})
			if stamp, err := lookup.ReadDatabaseGrant(ctx, boundary); err != nil || stamp.IsZero() {
				t.Fatalf("read %s before metadata: %v", grant.contract, err)
			}
		}
		accepted, err := authority.Open(ctx, fixture.primary)
		if err != nil {
			t.Fatalf("open %s: %v", grant.contract, err)
		}
		if err := authority.Confirm(ctx, accepted, boundary); err != nil {
			t.Fatalf("confirm %s: %v", grant.contract, err)
		}
		for _, caller := range []*walauthority.Client{client, journals, leases, migration} {
			login := grant.login
			if caller == grant.caller {
				login--
			}
			denied := caller.ForDatabaseContract(grant.contract, 16401, login)
			if isAPI {
				if primary, _ := denied.(store.WALReadiness).ReadWALReadiness(ctx, boundary); primary == nil {
					t.Fatalf("another caller or login got readiness for %s", grant.contract)
				}
			}
			if _, err := denied.Open(ctx, fixture.primary); err == nil {
				t.Fatalf("another caller or login opened %s", grant.contract)
			}
			if err := denied.Confirm(ctx, accepted, boundary); err == nil {
				t.Fatalf("another caller or login confirmed %s", grant.contract)
			}
		}
	}
	if _, err := migration.ForDatabaseContract(store.ContractJobMigration, 16401, 16515).Open(ctx, fixture.primary); err == nil {
		t.Fatal("the staging reader received the migration writer grant")
	}
	fixture.active.Store(false)
	if err := client.Confirm(ctx, approval, boundary); err == nil {
		t.Fatal("used stale WAL authority after withdrawal")
	}
	cancel()
	short, expire := context.WithTimeout(ctx, 150*time.Millisecond)
	defer expire()
	if _, err := client.Open(short, fixture.primary); err == nil {
		t.Fatal("accepted without an observation controller")
	}
}

func TestWALObservationPeerSeparation(t *testing.T) {
	leaf := launchAdmissionTestPeer(t, installationControllerProxyURI, time.Now().Add(time.Minute))
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	cfg := walauthority.OwnerConfig{InstallationID: "iori-mvp", Profile: walauthority.ProfileKindSingleNode,
		CallerURI: installationAPIProxyURI, Timeout: walObservationTimeout,
		AllowedCallers: []walauthority.OwnerCaller{{Role: "assignmentController", URI: installationControllerProxyURI, SPKISHA256: pin}}}
	h, release, err := openWALPublicationAPI(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for _, tc := range []struct {
		name, path string
		cert       *x509.Certificate
	}{
		{"other role", walObservationPath, launchAdmissionTestPeer(t, installationAPIProxyURI, time.Now().Add(time.Minute))},
		{"other key", walObservationPath, launchAdmissionTestPeer(t, installationControllerProxyURI, time.Now().Add(time.Minute))},
		{"query", walObservationPath + "?other", leaf},
		{"escaped path", strings.Replace(walObservationPath, "wal-", "%77al-", 1), leaf},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, tc.path, nil)
			r.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{tc.cert}, VerifiedChains: [][]*x509.Certificate{{tc.cert}}}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("unexpected peer result %d", w.Code)
			}
		})
	}
	cfg.AllowedCallers[0].Role = "proxy"
	if _, _, err := openWALPublicationAPI(t.Context(), cfg); err == nil {
		t.Fatal("accepted a misplaced controller identity")
	}
}

func TestWALControllerPreservesConfirmedIntake(t *testing.T) {
	c := genesisConfig{AssignmentController: true, TemplateIdentity: "sha256:" + strings.Repeat("a", 64),
		Cluster: "iori-postgres", Namespace: "prt-iori", Admission: "iori-mvp", InstallationID: "iori-mvp", NodeName: "iori-control-plane",
		OwnerWorkload: kubeobserve.KindWALGenesisProxy, PrimaryDSNFile: kindWALGenesisMount + "/primary.dsn",
		StandbyDSNFile: kindWALGenesisMount + "/standby.dsn", ConsumerDSNFile: kindWALGenesisMount + "/consumer.dsn",
		PostgresCAFile: kindWALGenesisMount + "/postgres-ca.crt", ServerCertificateFile: kindWALGenesisMount + "/postgres-server.crt",
		ReplicationCertificateFile: kindWALGenesisMount + "/postgres-replication.crt", TokenFile: kindWALGenesisMount + "/token",
		CAFile: kindWALGenesisMount + "/kube-ca.crt"}
	receipt, err := c.freshIntake(kubeobserve.ClosedWALBootstrap{UID: "a53cafb7-fcac-42c6-8f8d-6e18bff46c32", ResourceVersion: "7"}, "b53cafb7-fcac-42c6-8f8d-6e18bff46c32")
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := decodeGenesisJSON[genesisIntake]([]byte(receipt.JSON))
	if err != nil {
		t.Fatal(err)
	}
	profile, err := c.observationBackend(pinned)
	if err != nil || profile.expectedIntake == nil || *profile.expectedIntake != pinned ||
		profile.Postgres.Peers["primary"].DSNFile != c.PrimaryDSNFile || profile.Postgres.Peers["standby"].DSNFile != c.StandbyDSNFile {
		t.Fatalf("unbound runtime observation: %v", err)
	}
	pinned.AdmissionResourceVersion = "8"
	if _, err := c.observationBackend(pinned); err == nil {
		t.Fatal("accepted substituted intake")
	}
	c.PrimaryDSNFile = c.ConsumerDSNFile
	if _, err := c.observationBackend(*profile.expectedIntake); err == nil {
		t.Fatal("reused one-shot consumer")
	}
}

func TestWALObserverProjectionFollowsOnlyPostgresRenewal(t *testing.T) {
	dir := protectedFixtureDir(t)
	src := protectedFixtureDir(t)
	ca, issuer := writeTLSFiles(t, src)
	pair := effectTestCertificate(t, src, ca, issuer, "observer", "spiffe://test.local/observer", x509.ExtKeyUsageClientAuth, 1501)
	other := effectTestCertificate(t, src, ca, issuer, "other", "spiffe://test.local/observer", x509.ExtKeyUsageClientAuth, 1502)
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	files := map[string][]byte{
		"postgres-ca.crt": read(ca), "postgres-server.crt": read(ca), "postgres-replication.crt": read(ca),
		"observer.crt": read(pair.CertificateFile), "observer.key": read(pair.KeyFile), "token": []byte("v1"),
	}
	for filename, service := range map[string]string{"primary.dsn": "rw", "standby.dsn": "ro"} {
		files[filename] = []byte(fmt.Sprintf("postgresql://iori_wal_observer@iori-postgres-%s.prt-iori.svc:5432/iori?sslmode=verify-full&sslcert=%s/observer.crt&sslkey=%s/observer.key", service, dir, dir))
	}
	for name := range files {
		link(t, "..data/"+name, filepath.Join(dir, name))
	}
	fingerprint := walTLSGeneration(dir)
	number := 0
	publish := func() ([32]byte, error) {
		t.Helper()
		number++
		generation := fmt.Sprintf("..2026_12_04_04_05_06.%09d", number)
		data := filepath.Join(dir, generation)
		if err := os.Mkdir(data, 0755); err != nil {
			t.Fatal(err)
		}
		for name, body := range files {
			writeFile(t, data, name, body, 0400)
		}
		temporary := filepath.Join(dir, "..data_tmp")
		link(t, generation, temporary)
		if err := os.Rename(temporary, filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
		return fingerprint()
	}
	first, err := publish()
	if err != nil || first == ([32]byte{}) {
		t.Fatalf("initial mount: %v", err)
	}
	files["token"] = []byte("v2")
	if after, err := publish(); err != nil || after != first {
		t.Fatalf("SA renewal changed WAL material: %v", err)
	}
	files["observer.crt"] = read(other.CertificateFile)
	if _, err := publish(); err == nil {
		t.Fatal("mixed-generation key pair accepted")
	}
	files["observer.key"] = read(other.KeyFile)
	latest, err := publish()
	if err != nil || latest == first {
		t.Fatalf("new observer key not observed: %v", err)
	}
	for _, name := range []string{"postgres-ca.crt", "postgres-server.crt", "postgres-replication.crt"} {
		files[name] = read(other.CertificateFile)
		changed, err := publish()
		if err != nil || latest == changed {
			t.Fatalf("missed %s renewal: %v", name, err)
		}
		latest = changed
	}
	files["primary.dsn"] = files["standby.dsn"]
	if _, err := publish(); err == nil {
		t.Fatal("accepted a redirected primary")
	}
	if _, err := fingerprint(); err == nil {
		t.Fatal("reused a cached generation after failure")
	}
}
