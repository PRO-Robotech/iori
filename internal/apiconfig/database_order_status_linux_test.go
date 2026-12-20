//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestDatabaseOrderStatusUsesExistingAPICredentialAndAnIsolatedRoute(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	scope := f.session.Scope
	a := scope.Address
	basis := dborderstatus.Basis{
		InstallationID: scope.InstallationID, Address: a, RequestID: "primary",
		SourceID: databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, "primary"),
		Class:    "postgres-small", ControllerSubjectID: "service_account:sva00000000000000001",
		SpecDigest: "sha256:" + strings.Repeat("a", 64), ProtectedTargetsDigest: "sha256:" + strings.Repeat("b", 64),
		Revision: 1, AssignmentGeneration: 1,
	}
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	const directoryURI = "spiffe://provider.example/directory"
	const metadataURI = "spiffe://provider.example/metadata"
	const apiURI = "spiffe://provider.example/api"
	const publicationURI = "spiffe://provider.example/publication"
	server := effectTestCertificate(t, dir, ca, caKey, "directory", directoryURI, x509.ExtKeyUsageServerAuth, 61)
	metadata := effectTestCertificate(t, dir, ca, caKey, "metadata", metadataURI, x509.ExtKeyUsageClientAuth, 62)
	api := effectTestCertificate(t, dir, ca, caKey, "api", apiURI, x509.ExtKeyUsageClientAuth, 63)
	impostor := effectTestCertificate(t, dir, ca, caKey, "impostor", apiURI, x509.ExtKeyUsageClientAuth, 64)
	publication := effectTestCertificate(t, dir, ca, caKey, "publication", publicationURI, x509.ExtKeyUsageClientAuth, 65)
	pair := func(files MTLS) tls.Certificate {
		t.Helper()
		pair, err := loadKeyPair(files.CertificateFile, files.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		return pair
	}
	pin := func(cert tls.Certificate) [sha256.Size]byte { return sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo) }
	serverPin, metadataPin, apiPin := pin(pair(server)), pin(pair(metadata)), pin(pair(api))
	publicationPin := pin(pair(publication))
	check := func(context.Context) (time.Time, error) { return time.Time{}, dborderowner.ErrUnavailable }
	var reads atomic.Int32
	var corrupt atomic.Bool
	var staleOwnership atomic.Bool
	cfg := NativeDatabaseInstallationDirectory{
		InstallationID: scope.InstallationID,
		Provider: NativeDatabaseProviderRuntime{VaultAudience: f.session.VaultAudience,
			Listen:  ControllerListener{Address: "127.0.0.1:1", CertificateFile: server.CertificateFile, KeyFile: server.KeyFile, ClientCAFile: ca},
			PeerURI: metadataURI, PeerSPKI: metadataPin},
		ControllerDatabase: Database{DSNFile: dir + "/unused", CAFile: ca}, WAL: &walauthority.Client{},
		PublicationPeer: &AssignmentDatabasePublicationPeer{
			Address: fenceproof.Address(scope.Address), PeerURI: publicationURI, PeerSPKISHA256: hex.EncodeToString(publicationPin[:]),
		},
		StatusPeer:   &AssignmentDatabaseStatusPeer{PeerURI: apiURI, PeerSPKISHA256: hex.EncodeToString(apiPin[:])},
		CheckCNPG:    func(ctx context.Context, _ dborderowner.Scope) (time.Time, error) { return check(ctx) },
		CheckOpenBao: check,
		ResolveWriter: func(context.Context, dborderowner.Scope) (dborderbridge.NativeDatabaseProviderProfileSession, error) {
			return dborderbridge.NativeDatabaseProviderProfileSession{}, dborderowner.ErrUnavailable
		},
		ReadStatus: func(ctx context.Context, actual dborderstatus.Basis) (dborderstatus.Observation, error) {
			reads.Add(1)
			if actual != basis {
				t.Errorf("unexpected scoped status basis %+v", actual)
				return dborderstatus.Observation{}, dborderowner.ErrDenied
			}
			now := time.Now().UTC()
			fact := dborderstatus.Observation{Basis: basis, AdmissionDecisionID: uuid.NewString(), AdmissionSpecDigest: basis.SpecDigest,
				AdmissionRevision: 1, AdmissionAssignmentGeneration: 1, Reason: dborderstatus.PostgreSQLReady, SQLReachable: true,
				ObservedAt: now, FreshUntil: now.Add(time.Second)}
			if corrupt.Load() {
				fact.Basis.SourceID = "db-" + strings.Repeat("c", 64)
			}
			if dborderstatus.CNPGMetricsRequested(ctx) || dborderstatus.CNPGLogsRequested(ctx) {
				const cluster = "iori-fedcba987654321001234567-pg"
				proofTime := now
				if staleOwnership.Load() {
					proofTime = now.Add(-time.Second)
				}
				proof := &contract.Ownership{ClusterID: "fixture", ClusterName: cluster,
					ClusterUID: "00000000-0000-4000-8000-000000000011", DatabaseUID: "00000000-0000-4000-8000-000000000012",
					PodName: cluster + "-1", PodUID: "00000000-0000-4000-8000-000000000013",
					Since: now.Add(-time.Minute), ObservedAt: proofTime, FreshUntil: fact.FreshUntil}
				if dborderstatus.CNPGLogsRequested(ctx) {
					fact.CNPGLogs = proof
				} else {
					fact.CNPGMetrics = proof
				}
			}
			return fact, ctx.Err()
		},
	}

	for _, peer := range []AssignmentDatabaseStatusPeer{
		{PeerURI: apiURI, PeerSPKISHA256: hex.EncodeToString(metadataPin[:])},
		{PeerURI: metadataURI, PeerSPKISHA256: hex.EncodeToString(apiPin[:])},
		{PeerURI: directoryURI, PeerSPKISHA256: hex.EncodeToString(apiPin[:])},
		{PeerURI: publicationURI, PeerSPKISHA256: hex.EncodeToString(apiPin[:])},
		{PeerURI: apiURI, PeerSPKISHA256: hex.EncodeToString(publicationPin[:])},
	} {
		misconfigured := cfg
		misconfigured.StatusPeer = &peer
		if _, err := OpenNativeDatabaseInstallationDirectory(misconfigured); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("accepted shared directory peer: %v", err)
		}
	}
	listener, err := OpenNativeDatabaseInstallationDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := assignmentAdmissionProviderTestServe(t, listener)
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	local := databaseOrderStatusConfig{
		Origin: endpoint.URL, PeerURI: directoryURI, PeerSPKISHA256: hex.EncodeToString(serverPin[:]),
		CAFile: ca, Timeout: Duration(time.Second),
	}
	read, err := local.load(scope.InstallationID, ReferenceCatalog{Owner: &ReadOwner{TLS: api}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := read(t.Context(), basis); err != nil || got.Basis != basis || !got.SQLReachable {
		t.Fatalf("expected registered API identity to read verified status, got %+v, %v", got, err)
	}
	foreign := basis
	foreign.Address.EnvironmentID = "ien-00000000000000009"
	if _, err := read(t.Context(), foreign); !errors.Is(err, ownerhttp.ErrInvalidRequest) || reads.Load() != 1 {
		t.Fatalf("inconsistent source reached the controller: %v %d", err, reads.Load())
	}

	statusRaw, err := json.Marshal(dborderstatus.OwnerStatusRequest{
		Version: dborderstatus.OwnerStatusVersion, Nonce: uuid.NewString(), Basis: basis,
	})
	if err != nil {
		t.Fatal(err)
	}
	foreignAddress := foreign.Address
	foreign.SourceID = databaseidentity.SourceID(scope.InstallationID, foreignAddress.AccountID, foreignAddress.ProjectID,
		foreignAddress.ApplicationID, foreignAddress.EnvironmentID, foreign.RequestID)
	foreignRaw, err := json.Marshal(dborderstatus.OwnerStatusRequest{
		Version: dborderstatus.OwnerStatusVersion, Nonce: uuid.NewString(), Basis: foreign,
	})
	if err != nil {
		t.Fatal(err)
	}

	client := func(identity MTLS, path string) *ownerhttp.Client {
		t.Helper()
		c, err := ownerhttp.New(ownerhttp.Config{
			Origin: endpoint.URL, Path: path, PeerURI: directoryURI, PeerSPKISHA256: serverPin,
			RootCAs: roots, ClientCertificate: pair(identity), Timeout: time.Second,
			RequestLimit: dborderstatus.OwnerStatusLimit, ResponseLimit: dborderstatus.OwnerStatusLimit, MinTLSVersion: tls.VersionTLS13,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, tc := range []struct {
		name   string
		peer   MTLS
		path   string
		body   []byte
		status int
	}{
		{"metadata peer cannot read status", metadata, dborderstatus.OwnerStatusPath, statusRaw, http.StatusForbidden},
		{"retired publication peer fails handshake", publication, dborderstatus.OwnerStatusPath, statusRaw, 0},
		{"API peer cannot cross the enrolled publication scope", api, dborderstatus.OwnerStatusPath, foreignRaw, http.StatusForbidden},
		{"API peer cannot use provider probes", api, databaseProviderProbePath, []byte("{}"), http.StatusForbidden},
		{"metadata peer still reaches provider probe", metadata, databaseProviderProbePath, []byte("{}"), http.StatusBadRequest},
		{"wrong key with same URI fails handshake", impostor, dborderstatus.OwnerStatusPath, statusRaw, 0},
		{"duplicate version", api, dborderstatus.OwnerStatusPath, append([]byte(`{"version":1,`), statusRaw[1:]...), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, status, err := client(tc.peer, tc.path).PostStatus(t.Context(), tc.body)
			if (err != nil) != (tc.status == 0) || status != tc.status || len(raw) != 0 || reads.Load() != 1 {
				t.Fatalf("status %d, reads %d, bytes %d, error %v", status, reads.Load(), len(raw), err)
			}
		})
	}
	if _, status, err := client(api, dborderstatus.OwnerStatusPath).PostAuthorizedStatus(t.Context(), statusRaw, "unexpected-bearer"); err != nil ||
		status != http.StatusForbidden || reads.Load() != 1 {
		t.Fatalf("accepted supplemental credential: %d %d %v", status, reads.Load(), err)
	}
	corrupt.Store(true)
	if _, err := read(t.Context(), basis); !errors.Is(err, ownerhttp.ErrUnavailable) || reads.Load() != 2 {
		t.Fatalf("mismatched owner observation became public: %v %d", err, reads.Load())
	}
	corrupt.Store(false)
	got, err := dborderstatus.ReadCNPGMetrics(t.Context(), read, basis)
	if err != nil || got.CNPGMetrics == nil || got.CNPGMetrics.PodUID != "00000000-0000-4000-8000-000000000013" || reads.Load() != 3 {
		t.Fatalf("opt-in proof lost on the installed status transport: %+v, %v", got.CNPGMetrics, err)
	}
	staleOwnership.Store(true)
	if _, err := dborderstatus.ReadCNPGMetrics(t.Context(), read, basis); !errors.Is(err, ownerhttp.ErrUnavailable) || reads.Load() != 4 {
		t.Fatalf("cached ownership accepted as a new read: %v %d", err, reads.Load())
	}
	if _, err := dborderstatus.ReadCNPGLogs(t.Context(), read, basis); !errors.Is(err, ownerhttp.ErrUnavailable) || reads.Load() != 5 {
		t.Fatalf("cached database log proof accepted as a new read: %v %d", err, reads.Load())
	}
	staleOwnership.Store(false)
	got, err = dborderstatus.ReadCNPGLogs(t.Context(), read, basis)
	if err != nil || got.CNPGLogs == nil || got.CNPGMetrics != nil || got.CNPGLogs.DatabaseUID != "00000000-0000-4000-8000-000000000012" || reads.Load() != 6 {
		t.Fatalf("database log proof lost on the installed status transport: %+v, %v", got.CNPGLogs, err)
	}
}
