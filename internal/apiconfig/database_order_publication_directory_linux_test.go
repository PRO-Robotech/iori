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
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestDatabasePublicationDirectoryMTLS(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	cfg, transport, metadata, admission, impostor := publicationDirectoryTLS(t, f, sessions)
	for name, modify := range map[string]func(*AssignmentDatabasePublicationPeer){
		"metadata URI": func(p *AssignmentDatabasePublicationPeer) { p.PeerURI = cfg.Provider.PeerURI },
		"metadata key": func(p *AssignmentDatabasePublicationPeer) {
			p.PeerSPKISHA256 = hex.EncodeToString(cfg.Provider.PeerSPKI[:])
		},
		"admission URI": func(p *AssignmentDatabasePublicationPeer) { p.PeerURI = cfg.AdmissionPeer.PeerURI },
		"admission key": func(p *AssignmentDatabasePublicationPeer) { p.PeerSPKISHA256 = cfg.AdmissionPeer.PeerSPKISHA256 },
		"server URI":    func(p *AssignmentDatabasePublicationPeer) { p.PeerURI = transport.PeerURI },
	} {
		t.Run(name, func(t *testing.T) {
			peer, bad := *cfg.PublicationPeer, cfg
			modify(&peer)
			bad.PublicationPeer = &peer
			if _, err := OpenNativeDatabaseInstallationDirectory(bad); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("allowed a shared identity: %v", err)
			}
		})
	}
	read, err := kindidentity.NewBaoDatabasePublicationConfirmationClient(f.session.Scope, transport)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	base := publicationDirectoryObservation(f)
	key := base.Publication.Key
	assertUnavailable := func() {
		t.Helper()
		if got, err := read(ctx, key); got != (kindidentity.BaoDatabaseDataPKIConfirmation{}) || !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("unavailable writer returned a confirmation: %+v, %v", got, err)
		}
	}
	assertUnavailable()
	var reads atomic.Int32
	lease, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	register := func() func() {
		t.Helper()
		release, err := sessions.registerWithPublication(lease, f.session, func(ctx context.Context, asked dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
			if asked != key {
				return dborderbridge.NativePublicationObservation{}, dborderowner.ErrNotFound
			}
			fact := base
			fact.WALGeneration += uint64(reads.Add(1))
			fact.ObservedAt = time.Now().UTC()
			fact.ValidUntil = fact.ObservedAt.Add(time.Second)
			return fact, ctx.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
		return release
	}
	withdraw := register()
	start := time.Now()
	first, err := read(ctx, key)
	assignment := first.Assignment
	if err != nil || first.Publication != base.Publication || first.DecisionID != base.DecisionID || first.ServerSPKISHA256 != base.ServerSPKISHA256 ||
		assignment.Scope != key.Scope || assignment.EnrollmentGeneration != base.Publication.Enrollment.Generation ||
		assignment.AssignmentID != base.AssignmentID || assignment.AssignmentGeneration != base.AssignmentGeneration ||
		assignment.AssignmentRevision != base.AssignmentRevision || assignment.WorkloadServiceAccountID != base.WorkloadServiceAccountID ||
		assignment.WorkloadClientID != base.WorkloadClientID || assignment.WALGeneration != base.WALGeneration+1 ||
		assignment.ObservedAt.Before(start) || !assignment.ValidUntil.Equal(assignment.ObservedAt.Add(time.Second)) ||
		!jwsv1.ValidJTI(assignment.WriterSessionID) {
		t.Fatalf("wrong mTLS publication confirmation: %+v, %v", first, err)
	}
	second, err := read(ctx, key)
	if err != nil || second.Assignment.WriterSessionID != assignment.WriterSessionID ||
		second.Assignment.WALGeneration != assignment.WALGeneration+1 || !second.Assignment.ObservedAt.After(assignment.ObservedAt) {
		t.Fatalf("second callback did not freshly query the same writer: %+v, %v", second.Assignment, err)
	}

	request := dborderbridge.NativePublicationConfirmationRequest{Version: 1, Nonce: uuid.NewString(), Key: key}
	packet := directoryWireJSON(t, request)
	post := func(config ownerhttp.Config, path string, body []byte, expected int) {
		t.Helper()
		client := publicationRawClient(t, config, path)
		raw, status, err := client.PostStatus(ctx, body)
		if expected == 0 && err == nil || expected != 0 && err != nil || status != expected ||
			(status != http.StatusOK && len(raw) != 0) {
			t.Fatalf("expected HTTP status %d, got %d with %v", expected, status, err)
		}
	}
	path := dborderbridge.NativePublicationConfirmationPath
	handler, err := newDatabasePublicationDirectory(cfg.InstallationID, *cfg.PublicationPeer, cfg.Provider, cfg.AdmissionPeer, sessions)
	if err != nil {
		t.Fatal(err)
	}
	for _, declared := range []int64{dborderbridge.NativePublicationConfirmationLimit + 1, -1} {
		data := bytes.NewReader(bytes.Repeat([]byte{' '}, dborderbridge.NativePublicationConfirmationLimit+1))
		req := httptest.NewRequest(http.MethodPost, path, data)
		req.ContentLength = declared
		req.Header.Set("Content-Type", "application/json")
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
			PeerCertificates: []*x509.Certificate{transport.ClientCertificate.Leaf},
			VerifiedChains:   [][]*x509.Certificate{{transport.ClientCertificate.Leaf}}}
		response := publicationDeadlineRecorder{httptest.NewRecorder()}
		handler.serve(response, req)
		wantUnread := 0
		if declared > 0 {
			wantUnread = int(declared)
		}
		if response.Code != http.StatusBadRequest || response.Body.Len() != 0 || data.Len() != wantUnread {
			t.Fatalf("declared size %d returned HTTP %d with %d bytes unread", declared, response.Code, data.Len())
		}
	}
	post(metadata, path, packet, http.StatusForbidden)
	post(admission, path, packet, http.StatusForbidden)
	post(impostor, path, packet, 0)
	post(transport, databaseProviderProbePath, packet, http.StatusForbidden)
	post(transport, databaseProviderProfilePath, packet, http.StatusForbidden)
	post(transport, path, append([]byte(`{"version":1,`), packet[1:]...), http.StatusBadRequest)
	post(transport, path, append(bytes.Clone(packet[:len(packet)-1]), []byte(`,"extra":true}`)...), http.StatusBadRequest)
	if raw, status, err := publicationRawClient(t, transport, path).PostAuthorizedStatus(ctx, packet, "fixture"); err != nil ||
		status != http.StatusForbidden || len(raw) != 0 {
		t.Fatalf("accepted bearer authorization: %d, %v", status, err)
	}
	other := request
	other.Key.Scope.Address.EnvironmentID = "ien-00000000000000099"
	post(transport, path, directoryWireJSON(t, other), http.StatusForbidden)
	if got, err := read(ctx, other.Key); got != (kindidentity.BaoDatabaseDataPKIConfirmation{}) || !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("callback allowed a foreign Environment: %+v, %v", got, err)
	}
	other = request
	other.Key.RequestID = "undeclared"
	post(transport, path, directoryWireJSON(t, other), http.StatusServiceUnavailable)
	if reads.Load() != 2 {
		t.Fatalf("unauthorized request reached the confirmed order: %d reads", reads.Load())
	}

	withdraw()
	assertUnavailable()
	register()
	newFact, err := read(ctx, key)
	if err != nil || newFact.Publication != first.Publication || newFact.Assignment.WriterSessionID == assignment.WriterSessionID ||
		newFact.Assignment.WALGeneration != second.Assignment.WALGeneration+1 {
		t.Fatalf("replacement writer reused an old confirmation: %+v, %v", newFact.Assignment, err)
	}
	// Only an authenticated read of the admitted order can check the decision.
	pinned := request
	pinned.DecisionID = base.DecisionID
	post(transport, path, directoryWireJSON(t, pinned), http.StatusOK)
	pinned.DecisionID = uuid.NewString()
	post(transport, path, directoryWireJSON(t, pinned), http.StatusServiceUnavailable)
	if reads.Load() != 5 {
		t.Fatalf("expected the replacement writer and two independent decision reads, got %d", reads.Load())
	}
}

type publicationDeadlineRecorder struct{ *httptest.ResponseRecorder }

func (publicationDeadlineRecorder) SetReadDeadline(time.Time) error { return nil }

func TestDatabasePublicationDirectoryDiscardsReadDuringWithdrawal(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	_, transport, _, _, _ := publicationDirectoryTLS(t, f, sessions)
	read, err := kindidentity.NewBaoDatabasePublicationConfirmationClient(f.session.Scope, transport)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	base := publicationDirectoryObservation(f)
	started, canceled, finish := make(chan struct{}), make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(finish) })
	release, err := sessions.registerWithPublication(ctx, f.session, func(read context.Context, _ dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
		close(started)
		<-read.Done()
		close(canceled)
		<-finish
		fact := base
		fact.ObservedAt = time.Now().UTC()
		fact.ValidUntil = fact.ObservedAt.Add(time.Second)
		return fact, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	defer unblock()
	result, withdrawn := make(chan error, 1), make(chan struct{})
	go func() {
		got, err := read(ctx, base.Publication.Key)
		if got != (kindidentity.BaoDatabaseDataPKIConfirmation{}) {
			t.Error("withdrawn writer returned a publication")
		}
		result <- err
	}()
	waitDatabaseOrderRuntime(t, ctx, started)
	go func() {
		release()
		close(withdrawn)
	}()
	waitDatabaseOrderRuntime(t, ctx, canceled)
	if _, err := sessions.register(ctx, f.session); !errors.Is(err, dborderowner.ErrConflict) {
		t.Fatalf("replacement started before the old writer drained: %v", err)
	}
	unblock()
	waitDatabaseOrderRuntime(t, ctx, withdrawn)
	select {
	case err := <-result:
		if !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("expected unavailable after withdrawal, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("withdrawn publication did not release its request")
	}
}

func TestDatabasePublicationConfirmationRejectsMismatchedResults(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	sessions, err := newActiveDatabaseWriterSessions(f.session.Scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	cfg, transport, _, _, _ := publicationDirectoryTLS(t, f, sessions)
	server, err := OpenNativeDatabaseInstallationDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	base := publicationDirectoryObservation(f)
	id := uuid.NewString()
	var previousNonce atomic.Pointer[string]
	mutations := []struct {
		name   string
		mutate func(*dborderbridge.NativePublicationConfirmationResponse)
	}{
		{"replayed nonce", func(reply *dborderbridge.NativePublicationConfirmationResponse) {
			reply.Request.Nonce = *previousNonce.Load()
		}},
		{"wrong order", func(reply *dborderbridge.NativePublicationConfirmationResponse) {
			reply.Observation.Publication.Key.RequestID = "other"
		}},
		{"substituted decision in observation", func(reply *dborderbridge.NativePublicationConfirmationResponse) {
			reply.Observation.DecisionID = uuid.NewString()
		}},
		{"substituted decision in echo", func(reply *dborderbridge.NativePublicationConfirmationResponse) {
			reply.Request.DecisionID = uuid.NewString()
		}},
		{"stale observation", func(reply *dborderbridge.NativePublicationConfirmationResponse) {
			reply.Observation.ObservedAt = time.Now().Add(-time.Second)
		}},
		{"expired evidence", func(reply *dborderbridge.NativePublicationConfirmationResponse) {
			reply.Observation.ValidUntil = time.Now()
		}},
		{"unbounded lifetime", func(reply *dborderbridge.NativePublicationConfirmationResponse) {
			reply.Observation.ValidUntil = time.Now().Add(time.Minute)
		}},
		{"missing workload identity", func(reply *dborderbridge.NativePublicationConfirmationResponse) {
			reply.Observation.WorkloadClientID = ""
		}},
		{"missing issuer enrollment", func(reply *dborderbridge.NativePublicationConfirmationResponse) {
			reply.Observation.Publication.Enrollment.Generation = ""
		}},
		{"missing WAL approval", func(reply *dborderbridge.NativePublicationConfirmationResponse) { reply.Observation.WALGeneration = 0 }},
		{"missing writer session", func(reply *dborderbridge.NativePublicationConfirmationResponse) { reply.WriterSessionID = "" }},
	}
	var mutation atomic.Int32
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		var request dborderbridge.NativePublicationConfirmationRequest
		if err != nil || !dborderbridge.DecodeNativePublicationPacket(raw, &request) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fact := base
		fact.ObservedAt = time.Now().UTC()
		fact.ValidUntil = fact.ObservedAt.Add(time.Second)
		reply := dborderbridge.NativePublicationConfirmationResponse{Request: request, WriterSessionID: id, Observation: fact}
		if index := mutation.Load(); index > 0 {
			mutations[index-1].mutate(&reply)
		} else {
			previousNonce.Store(&request.Nonce)
		}
		body, err := json.Marshal(reply)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
	transport.Origin = assignmentAdmissionProviderTestServe(t, server).URL
	read, err := kindidentity.NewBaoDatabasePublicationDecisionConfirmationClient(f.session.Scope, transport, base.DecisionID)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := read(t.Context(), base.Publication.Key); err != nil || result.DecisionID != base.DecisionID {
		t.Fatalf("the valid control response failed: %v", err)
	}
	for i, change := range mutations {
		t.Run(change.name, func(t *testing.T) {
			mutation.Store(int32(i + 1))
			if got, err := read(t.Context(), base.Publication.Key); got != (kindidentity.BaoDatabaseDataPKIConfirmation{}) ||
				!errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("accepted mismatched authority: %+v, %v", got, err)
			}
		})
	}
}

func publicationDirectoryObservation(f *nativeProviderSourceFixture) dborderbridge.NativePublicationObservation {
	s := f.session.Scope
	a := s.Address
	const request = "primary"
	source := databaseidentity.SourceID(s.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, request)
	vault := f.session.Vault
	vault.KVMount = "iori-d5-kv"
	p := dborderowner.Publication{
		Key: dborderowner.Key{Scope: s, RequestID: request}, AttemptID: uuid.NewString(),
		Resources: dborderowner.Resources{ClusterID: f.session.ClusterID, NamespaceUID: f.session.ProviderNamespaceUID,
			DatabaseClusterUID: uuid.NewString(), DatabaseUID: uuid.NewString(), RuntimeRoleUID: uuid.NewString()},
		Binding: dborderowner.Binding{SourceID: source, LogicalVersion: "initial", Reference: workloaddelivery.Reference{
			Path: vault.KVMount + "/data/orders/" + source, Version: "1"}},
		Vault: vault, Enrollment: f.observation.Enrollment, SourceRevision: "1",
		SourceDigest: "sha256:" + strings.Repeat("a", 64), EvidenceDigest: "sha256:" + strings.Repeat("b", 64),
		PublishedAt: time.Now().UTC().Add(-time.Minute),
	}
	return dborderbridge.NativePublicationObservation{Publication: p, DecisionID: uuid.NewString(), AssignmentID: f.session.TargetID,
		AssignmentGeneration: f.selection.AssignmentGeneration, AssignmentRevision: f.selection.SpecRevision,
		WorkloadServiceAccountID: f.selection.ServiceAccountID, WorkloadClientID: f.selection.ClientID,
		WALGeneration: 17, ServerSPKISHA256: sha256.Sum256([]byte("OpenBao endpoint"))}
}

func publicationDirectoryTLS(t *testing.T, f *nativeProviderSourceFixture, sessions *activeDatabaseWriterSessions,
) (NativeDatabaseInstallationDirectory, ownerhttp.Config, ownerhttp.Config, ownerhttp.Config, ownerhttp.Config) {
	t.Helper()
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	const serverURI = "spiffe://provider.example/directory"
	const metadataURI = "spiffe://provider.example/metadata"
	const admissionURI = "spiffe://provider.example/admission"
	const publicationURI = "spiffe://provider.example/publication"
	makeCert := func(name, uri string, serial int64, use x509.ExtKeyUsage) (MTLS, tls.Certificate) {
		t.Helper()
		files := effectTestCertificate(t, dir, ca, caKey, name, uri, use, serial)
		pair, err := tls.LoadX509KeyPair(files.CertificateFile, files.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		return files, pair
	}
	files, serverLeaf := makeCert("directory", serverURI, 61, x509.ExtKeyUsageServerAuth)
	_, metadata := makeCert("metadata", metadataURI, 62, x509.ExtKeyUsageClientAuth)
	_, admission := makeCert("admission", admissionURI, 63, x509.ExtKeyUsageClientAuth)
	_, publication := makeCert("publication", publicationURI, 64, x509.ExtKeyUsageClientAuth)
	_, impostor := makeCert("impostor", publicationURI, 65, x509.ExtKeyUsageClientAuth)
	fingerprint := func(pair tls.Certificate) string {
		pin := sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo)
		return hex.EncodeToString(pin[:])
	}
	fixtureCheck := func(context.Context) (time.Time, error) { return time.Time{}, dborderowner.ErrUnavailable }
	address := fenceproof.Address(f.session.Scope.Address)
	cfg := NativeDatabaseInstallationDirectory{
		InstallationID: f.session.Scope.InstallationID,
		Provider: NativeDatabaseProviderRuntime{VaultAudience: f.session.VaultAudience,
			Listen:  ControllerListener{Address: "127.0.0.1:1", CertificateFile: files.CertificateFile, KeyFile: files.KeyFile, ClientCAFile: ca},
			PeerURI: metadataURI, PeerSPKI: sha256.Sum256(metadata.Leaf.RawSubjectPublicKeyInfo)},
		ControllerDatabase: Database{DSNFile: dir + "/unused", CAFile: ca}, WAL: &walauthority.Client{},
		AdmissionPeer: &AssignmentDatabaseAdmissionProviderPeer{Address: address, PeerURI: admissionURI, PeerSPKISHA256: fingerprint(admission)},
		PublicationPeer: &AssignmentDatabasePublicationPeer{
			Address: address, PeerURI: publicationURI, PeerSPKISHA256: fingerprint(publication)},
		CheckCNPG:    func(ctx context.Context, _ dborderowner.Scope) (time.Time, error) { return fixtureCheck(ctx) },
		CheckOpenBao: fixtureCheck, ResolveWriter: sessions.resolve, publicationWriters: sessions,
	}
	server, err := OpenNativeDatabaseInstallationDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := assignmentAdmissionProviderTestServe(t, server)
	roots := x509.NewCertPool()
	roots.AddCert(serverLeaf.Leaf)
	transport := func(cert tls.Certificate) ownerhttp.Config {
		return ownerhttp.Config{Origin: endpoint.URL, PeerURI: serverURI, RootCAs: roots, ClientCertificate: cert}
	}
	return cfg, transport(publication), transport(metadata), transport(admission), transport(impostor)
}

func publicationRawClient(t *testing.T, transport ownerhttp.Config, path string) *ownerhttp.Client {
	t.Helper()
	transport.Path = path
	transport.MinTLSVersion = tls.VersionTLS13
	transport.Timeout = dborderowner.DatabaseProviderProbeLifetime
	transport.RequestLimit = dborderbridge.NativePublicationConfirmationLimit
	transport.ResponseLimit = dborderbridge.NativePublicationConfirmationLimit
	client, err := ownerhttp.New(transport)
	if err != nil {
		t.Fatal(err)
	}
	return client
}
