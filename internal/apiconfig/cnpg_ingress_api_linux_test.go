//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

func TestCNPGIngressRequestBodyLimit(t *testing.T) {
	msg := cnpgIngressMessage{RequestID: uuid.NewString(), NamespaceUID: uuid.NewString(), Body: json.RawMessage(`{}`)}
	base, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	msg.Action = strings.Repeat("a", cnpgNetworkObjectLimit-len(base))
	payload, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	trailing := append(bytes.Clone(payload), 'x', 'y')
	api := &cnpgIngressAPI{source: &cnpgNetworkSource{network: &cnpgNetworkDirectory{namespaceUID: msg.NamespaceUID}}}
	peer := &x509.Certificate{NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute)}
	for _, tc := range []struct {
		name          string
		payload       []byte
		contentLength int64
		wantStatus    int
		wantRead      int
	}{
		{"declared at limit", payload, cnpgNetworkObjectLimit, http.StatusOK, cnpgNetworkObjectLimit},
		{"stream at limit", payload, -1, http.StatusOK, cnpgNetworkObjectLimit},
		{"declared above limit", payload, cnpgNetworkObjectLimit + 1, http.StatusBadRequest, 0},
		{"stream above limit", trailing, -1, http.StatusBadRequest, cnpgNetworkObjectLimit + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := bytes.NewReader(tc.payload)
			req := httptest.NewRequest(http.MethodPost, cnpgIngressAPIPath, body)
			req.ContentLength = tc.contentLength
			req.Header.Set("Content-Type", "application/json")
			req.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{peer}, VerifiedChains: [][]*x509.Certificate{{peer}}}
			res := httptest.NewRecorder()
			api.ServeHTTP(res, req)
			if read := len(tc.payload) - body.Len(); res.Code != tc.wantStatus || read != tc.wantRead {
				t.Fatalf("status = %d, bytes read = %d, want %d and %d", res.Code, read, tc.wantStatus, tc.wantRead)
			}
		})
	}
}

func TestCNPGIngressPostgreSQLJSONB(t *testing.T) {
	dir := os.Getenv("IORI_DL01_SOCKET")
	if dir == "" {
		t.Skip("needs the isolated PostgreSQL fixture")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal("PostgreSQL socket directory is not absolute")
	}
	cfg, err := pgx.ParseConfig("user=iori_dl01_admin dbname=postgres port=5432 sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Fallbacks = dir, nil
	db, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(context.Background())
	intent, _ := migrationNetworkFixture(t, 0)
	canonical, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	var pg, extra, missing json.RawMessage
	if err := db.QueryRow(t.Context(), `SELECT b, b || '{"extra":1}'::jsonb, b - 'Prepare' FROM (SELECT $1::jsonb b) AS row`, canonical).Scan(&pg, &extra, &missing); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(pg, canonical) {
		t.Fatal("the fixture must exercise jsonb reordering")
	}
	for _, bad := range []json.RawMessage{extra, missing} {
		if _, ok := decodeCNPGJournalIntent(bad, intent.targetNamespaceUID(), intent.Lease.Key.DecisionID); ok {
			t.Fatal("invalid journal schema accepted")
		}
	}
	got, ok := decodeCNPGJournalIntent(pg, intent.targetNamespaceUID(), intent.Lease.Key.DecisionID)
	if !ok || got != intent {
		t.Fatal("jsonb lost the admitted migration")
	}
	var wire cnpgMigrationNetworkIntent
	if decodeDatabaseOwnerPacket(pg, &wire) {
		t.Fatal("the wire protocol also accepted the noncanonical database representation")
	}
}

func cnpgIngressTLSFixture(t *testing.T, api *cnpgIngressAPI) (cnpgIngressClient, cnpgIngressClient) {
	t.Helper()
	d := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, d)
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	issuer := effectTestCertificate(t, d, ca, key, "proxy", installationProxyServerURI, x509.ExtKeyUsageServerAuth, 321)
	writer := orderAdmissionTestClientPair(t, d, ca, key, "controller", installationControllerProxyURI, 322)
	reader := orderAdmissionTestClientPair(t, d, ca, key, "reader", installationAPIProxyURI, 323)
	peers := []referencemeta.DatabaseOwnerPeer{
		{Role: referencemeta.DatabaseProvisionerRole, URI: installationControllerProxyURI, SPKISHA256: sha256.Sum256(writer.Leaf.RawSubjectPublicKeyInfo)},
		{Role: referencemeta.DatabaseDeclarationRole, URI: installationAPIProxyURI, SPKISHA256: sha256.Sum256(reader.Leaf.RawSubjectPublicKeyInfo)},
	}
	server, err := databaseOrderMetadataListener(ControllerListener{Address: "127.0.0.1:1", CertificateFile: issuer.CertificateFile, KeyFile: issuer.KeyFile, ClientCAFile: ca}, peers, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := databaseOrderGuardKey(t)
	admission := installedDatabaseAdmission{ingress: api, pin: dborderproof.VerificationKey{Issuer: "provider", KeyID: "admission", PublicKey: pub}}
	server.Handler = http.NotFoundHandler()
	if err := admission.mount(server, peers); err != nil {
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(server.Handler)
	endpoint.TLS, endpoint.Config.ErrorLog = server.TLSConfig, server.ErrorLog
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	newClient := func(cert tls.Certificate) cnpgIngressClient {
		cl, err := ownerhttp.New(ownerhttp.Config{Origin: endpoint.URL, Path: cnpgIngressAPIPath, PeerURI: installationProxyServerURI,
			RootCAs: roots, ClientCertificate: cert, Timeout: 15 * time.Second, MinTLSVersion: tls.VersionTLS13,
			RequestLimit: cnpgNetworkObjectLimit, ResponseLimit: cnpgNetworkPageLimit,
			PeerSPKISHA256: sha256.Sum256(server.TLSConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo)})
		if err != nil {
			t.Fatal(err)
		}
		return cnpgIngressClient{namespaceUID: api.source.network.namespaceUID, post: cl.Post}
	}
	return newClient(writer), newClient(reader)
}

func TestCNPGIngressControllerViaCentralAPI(t *testing.T) {
	intent, _ := migrationNetworkFixture(t, 0)
	id, ns := intent.Lease.Key.DecisionID, intent.targetNamespaceUID()
	raw, err := json.MarshalIndent(intent, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	api := proxyIngressAPI(WithProxyIngressAPI(ctx))
	api.source = &cnpgNetworkSource{network: &cnpgNetworkDirectory{namespaceUID: ns}}
	var reads, revokes atomic.Int32
	var deny, unavailable atomic.Bool
	api.migrations = &cnpgIngressMigrations{
		namespaceUID: ns,
		read: func(ctx context.Context, after string, limit int) ([]dbordereffect.CNPGMigrationNetworkRow, error) {
			reads.Add(1)
			if after != "" {
				return nil, nil
			}
			return []dbordereffect.CNPGMigrationNetworkRow{{DecisionID: id, Intent: raw}}, nil
		},
		lookup: func(_ context.Context, decision string) (json.RawMessage, error) {
			if decision != id {
				return nil, dborderowner.ErrDenied
			}
			return raw, nil
		},
		readLease: func(_ context.Context, lease dbordereffect.CNPGMigrationLeaseRequest) (dbordereffect.CNPGMigrationLeaseRecord, error) {
			return dbordereffect.CNPGMigrationLeaseRecord{Request: lease, Version: 2, Phase: dbordereffect.CNPGMigrationIssued, LoginOID: 73}, nil
		},
		check: func(ctx context.Context, got cnpgMigrationNetworkIntent) error {
			if unavailable.Load() {
				return errors.Join(workloadfederation.ErrApprovalUnavailable, workloadfederation.ErrApprovalDenied)
			}
			if until, ok := ctx.Deadline(); !ok || time.Until(until) <= 6*time.Second {
				return workloadfederation.ErrApprovalUnavailable
			}
			if got != intent || deny.Load() {
				return workloadfederation.ErrApprovalDenied
			}
			return nil
		},
		revoke: func(_ context.Context, lease dbordereffect.CNPGMigrationLeaseRequest) error {
			if lease != intent.Lease {
				return workloadfederation.ErrApprovalDenied
			}
			revokes.Add(1)
			return nil
		},
	}
	controller, reader := cnpgIngressTLSFixture(t, api)
	cross := controller
	cross.namespaceUID = uuid.NewString()
	for _, wrong := range []cnpgIngressClient{reader, cross} {
		if _, err := wrong.read(ctx, "", 1); err == nil || reads.Load() != 0 {
			t.Fatal("a non-provisioner or foreign namespace reached the journal")
		}
	}
	kube, state := migrationNetworkKubeFixture(t, intent)
	state.additional = []json.RawMessage{migrationCNPGInstances}
	network := newNativeJobMigrationNetwork(kube)
	network.sweep(ctx, controller.read, controller.check, controller.revoked)
	if state.object == nil || len(state.object.Spec.Ingress) != 1 || reads.Load() != 1 {
		t.Fatal("did not recover the issued grant over mTLS")
	}
	// The proxy can wait on an observation without owning any Kubernetes transport.
	live, stop := context.WithCancel(ctx)
	join := network.start(live, controller.read, controller.check, controller.revoked)
	done := make(chan struct{})
	go func() { defer close(done); controller.observe(live, nil, network) }()
	err = api.wait.migration(ctx, intent.Lease, intent.Witness)
	stop()
	<-done
	join()
	if err != nil {
		t.Fatalf("delivery did not receive a fresh status: %v", err)
	}
	if state.object == nil || len(state.object.Spec.Ingress) != 0 || revokes.Load() != 0 {
		t.Fatal("shutdown must close ingress without revoking an active lease")
	}
	if err := controller.revoked(ctx, intent); err == nil || revokes.Load() != 0 {
		t.Fatal("a closure report revoked a still authorized migration")
	}
	deny.Store(true)
	changed := intent
	changed.AttemptID = uuid.NewString()
	if err := controller.revoked(ctx, changed); err == nil || revokes.Load() != 0 {
		t.Fatal("a different Prepare receipt revoked the lease")
	}
	if err := controller.check(ctx, intent); !errors.Is(err, workloadfederation.ErrApprovalDenied) || revokes.Load() != 0 {
		t.Fatal("a read-only confirmation triggered revocation")
	}
	unavailable.Store(true)
	if err := controller.revoked(ctx, intent); err == nil || revokes.Load() != 0 {
		t.Fatal("an unavailable authority revoked the lease")
	}
	unavailable.Store(false)
	if err := controller.revoked(ctx, intent); err != nil || revokes.Load() != 1 {
		t.Fatalf("confirmed withdrawal did not revoke the exact grant: %v", err)
	}
}

func TestCNPGIngressCannotReplayObservationAcrossCalls(t *testing.T) {
	var stored []byte
	c := cnpgIngressClient{namespaceUID: uuid.NewString(), post: func(ctx context.Context, payload []byte) ([]byte, error) {
		if stored == nil {
			var msg cnpgIngressMessage
			if !decodeDatabaseOwnerPacket(payload, &msg) {
				t.Fatal("invalid request")
			}
			msg.Outcome = "ok"
			msg.Body = json.RawMessage("{}")
			stored, _ = json.Marshal(msg)
		}
		return stored, nil
	}}
	for attempt := 0; attempt < 2; attempt++ {
		err := c.call(t.Context(), cnpgIngressComplete, cnpgIngressWaitResult{ID: uuid.NewString(), Code: cnpgIngressWaitDenied}, &struct{}{})
		if (err == nil) != (attempt == 0) {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
	}
}
