// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseEnrollmentDirectoryHTTPS(t *testing.T) {
	scope := dborderowner.Scope{InstallationID: "test-installation", Address: store.Address{
		AccountID: "acc00000000000000002", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}
	neighbor := scope.Address
	neighbor.EnvironmentID = "ien-00000000000000002"
	current := enrollmentDirectoryTarget(t, scope.Address)
	generation := uuid.NewString()
	directory := &testEnrollmentReader{addresses: []store.Address{scope.Address, neighbor}, generation: generation, scope: scope}
	keys, err := service.NewCursorKeys("test", map[string][]byte{"test": bytes.Repeat([]byte{1}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	const home = "acc00000000000000001"
	const controller = "sva00000000000000003"
	const targetID = "workload"
	cursor, err := keys.NewDatabaseEnrollmentCursor(scope.InstallationID, kindidentity.DatabaseEnrollmentDirectoryClientURI, home, controller, targetID)
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	var reports atomic.Int32
	var persisted atomic.Pointer[[]byte]
	var changeIdentity, deferScope atomic.Bool
	authority := &databaseEnrollmentAuthority{
		installation: scope.InstallationID, controller: "service_account:" + controller,
		workload: dborderbridge.InstallationWorkloadTarget{TargetID: targetID, ComponentID: "web", RequiredPlatforms: []string{"linux/amd64"}},
		cluster:  current.LiveWorkloadIdentity.ClusterId, audience: current.LiveWorkloadIdentity.Audience,
		cursor: cursor, directory: directory, slots: make(chan struct{}, 4), bindingSlots: make(chan struct{}, 4),
		openBaoSPKI: sha256.Sum256([]byte("the installed OpenBao server")),
		submitReport: func(_ context.Context, w store.DatabaseEnrollmentWitness) error {
			if w.InstallationID != scope.InstallationID || w.Address != scope.Address || w.EnrollmentGeneration != generation ||
				w.Revision != 7 || w.AssignmentGeneration != 1 || w.WALGeneration != 4 || w.ReceiptSHA256 == ([sha256.Size]byte{}) ||
				w.ObservedAt.IsZero() || !w.ObservedAt.Before(w.SubmitUntil) {
				return store.ErrDatabaseEnrollmentWitnessConflict
			}
			var witness kindidentity.BaoDatabaseFoundationAuditWitness
			if json.Unmarshal(w.Payload, &witness) != nil || witness.Available != w.Available ||
				witness.ReceiptSHA256 != w.ReceiptSHA256 || witness.ReportNonce != w.Nonce {
				return store.ErrDatabaseEnrollmentWitnessConflict
			}
			reports.Add(1)
			if w.Available {
				raw := bytes.Clone(w.Payload)
				persisted.Store(&raw)
			} else {
				persisted.Store(nil)
			}
			return nil
		},
		readWitness: func(_ context.Context, asked dborderowner.Scope, uuid string) ([]byte, error) {
			raw := persisted.Load()
			if asked != scope || uuid != generation || raw == nil {
				return nil, dborderowner.ErrNotFound
			}
			return *raw, nil
		},
		target: func(_ context.Context, a store.Address) (*ioriv1.ControllerTarget, error) {
			if a != scope.Address {
				return nil, dborderowner.ErrDenied
			}
			if deferScope.Load() {
				return nil, dborderowner.ErrUnavailable
			}
			n := reads.Add(1)
			target := proto.CloneOf(current)
			if changeIdentity.Load() && n%2 == 0 {
				target.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
			}
			return target, nil
		},
	}
	serverCA := newEnrollmentTestCertificate(t, nil, "", 1, nil)
	candidateCA := newEnrollmentTestCertificate(t, nil, "", 2, nil)
	platformCA := newEnrollmentTestCertificate(t, nil, "", 3, nil)
	serverCert := newEnrollmentTestCertificate(t, &serverCA, kindidentity.DatabaseEnrollmentDirectoryServerURI, 11, nil)
	platform := newEnrollmentTestCertificate(t, &platformCA, kindidentity.DatabaseEnrollmentDirectoryClientURI, 12, nil)
	candidate := newEnrollmentTestCertificate(t, &candidateCA, "spiffe://test/projection-client", 13, nil)
	guardReader := newEnrollmentTestCertificate(t, &platformCA, dbordereffect.CNPGKindWriterGuardReaderURI, 14, nil)
	writer := newEnrollmentTestCertificate(t, &platformCA, kindidentity.DatabaseWriterDirectoryClientURI, 15, nil)
	guardPin := sha256.Sum256(guardReader.Leaf.RawSubjectPublicKeyInfo)
	verifier := newEnrollmentTestCertificate(t, &platformCA, dbordereffect.CNPGKindQualificationVerifierURI, 15, nil)
	verifierPin := sha256.Sum256(verifier.Leaf.RawSubjectPublicKeyInfo)
	authority.clientSPKI = sha256.Sum256(platform.Leaf.RawSubjectPublicKeyInfo)
	authority.writerSPKI = sha256.Sum256(writer.Leaf.RawSubjectPublicKeyInfo)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.Config.TLSConfig = &tls.Config{
		Certificates: []tls.Certificate{serverCert}, ClientCAs: runtimeRoots(candidateCA),
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13,
	}
	// The native fence reloads its serving leaf before the directory mounts.
	// Trust is installed once using the validated startup leaf.
	server.Config.TLSConfig.Certificates = nil
	server.Config.TLSConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &serverCert, nil }
	server.Config.TLSConfig, err = configureRestrictedProjectionClients(server.Config.TLSConfig, serverCert.Leaf,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: platformCA.Leaf.Raw}),
		restrictedProjectionClient{uri: kindidentity.DatabaseEnrollmentDirectoryClientURI, pin: func() ([sha256.Size]byte, error) {
			return authority.clientSPKI, nil
		}},
		restrictedProjectionClient{uri: dbordereffect.CNPGKindWriterGuardReaderURI, pin: func() ([sha256.Size]byte, error) {
			return guardPin, nil
		}},
		restrictedProjectionClient{uri: kindidentity.DatabaseWriterDirectoryClientURI, pin: func() ([sha256.Size]byte, error) {
			return authority.writerSPKI, nil
		}},
		restrictedProjectionClient{uri: dbordereffect.CNPGKindQualificationVerifierURI, pin: func() ([sha256.Size]byte, error) {
			return verifierPin, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], dbordereffect.CNPGKindWriterGuardReaderURI) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	qualification := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], dbordereffect.CNPGKindQualificationVerifierURI) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	server.Config.Handler = kindCNPGWriterFenceRoutes(server.Config.Handler, CNPGKindWriterFenceHandlers{
		Fence: http.NotFoundHandler(), GuardState: guarded, CreateAudit: guarded, QualificationCapture: qualification,
	})
	authority.mount(server.Config)
	server.Listener = tls.NewListener(server.Listener, server.Config.TLSConfig)
	server.Start()
	server.URL = "https://" + server.Listener.Addr().String()
	t.Cleanup(server.Close)
	transport := ownerhttp.Config{Origin: server.URL, PeerURI: kindidentity.DatabaseEnrollmentDirectoryServerURI,
		PeerSPKISHA256: sha256.Sum256(serverCert.Leaf.RawSubjectPublicKeyInfo), ClientCertificate: platform, RootCAs: runtimeRoots(serverCA)}

	var position string
	work, err := kindidentity.NewBaoDatabaseControllerWorkClient(scope.InstallationID, transport, &position)
	if err != nil {
		t.Fatal(err)
	}
	confirm, err := kindidentity.NewBaoDatabaseEnrollmentConfirmationClient(scope.InstallationID, transport)
	if err != nil {
		t.Fatal(err)
	}
	item, err := work(t.Context())
	if err != nil || item == nil || item.Scope != scope || item.EnrollmentGeneration != generation ||
		!slices.Equal(item.PublicationKeys, []dborderowner.Key{{Scope: scope, RequestID: "primary"}}) ||
		position == "" || strings.Contains(position, scope.Address.EnvironmentID) || reads.Load() != 2 {
		t.Fatalf("incorrect installed work and continuation: %+v, %v", item, err)
	}
	if next, err := work(t.Context()); err != nil || next != nil || position != "" {
		t.Fatalf("denied neighboring scope was exposed: %+v, %v", next, err)
	}
	fact, err := confirm(t.Context(), scope, generation)
	if err != nil || fact.Scope != scope || fact.EnrollmentGeneration != generation || fact.AssignmentID != targetID ||
		fact.AssignmentGeneration != 1 || fact.AssignmentRevision != 7 || fact.WALGeneration != 4 ||
		fact.WorkloadClientID != current.LiveWorkloadIdentity.ClientId ||
		fact.WorkloadServiceAccountID != current.LiveWorkloadIdentity.ServiceAccountId ||
		fact.WriterSessionID != "" || !time.Now().Before(fact.ValidUntil) {
		t.Fatalf("incorrect fresh enrollment confirmation: %+v, %v", fact, err)
	}
	if _, err := confirm(t.Context(), scope, uuid.NewString()); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("accepted a different SQL enrollment generation: %v", err)
	}
	changeIdentity.Store(true)
	if _, err := confirm(t.Context(), scope, generation); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("confirmed a federation that changed across readback: %v", err)
	}
	changeIdentity.Store(false)
	reportTransport := transport
	reportTransport.Path = kindidentity.BaoDatabaseEnrollmentReportPath
	reportTransport.Timeout = 3 * time.Second
	reportTransport.RequestLimit = kindidentity.BaoDatabaseEnrollmentReportLimit
	reportTransport.ResponseLimit = kindidentity.BaoDatabaseEnrollmentReportLimit
	reportClient, err := ownerhttp.New(reportTransport)
	if err != nil {
		t.Fatal(err)
	}
	writerTransport := transport
	writerTransport.ClientCertificate = writer
	readWitness, err := kindidentity.NewDatabaseEnrollmentWitnessClient(scope.InstallationID, writerTransport)
	if err != nil {
		t.Fatal(err)
	}
	for _, available := range []bool{true, false} {
		current, err := confirm(t.Context(), scope, generation)
		if err != nil {
			t.Fatal(err)
		}
		request := enrollmentSubmissionRequest(t, current, authority.openBaoSPKI, available)
		wire, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := reportClient.Post(t.Context(), wire)
		var got kindidentity.BaoDatabaseEnrollmentSubmission
		if err != nil || json.Unmarshal(raw, &got) != nil || got != request.Submission() {
			t.Fatalf("incorrect enrollment submission acknowledgment: %+v, %v", got, err)
		}
		witness, err := readWitness(t.Context(), scope, generation)
		if available {
			if err != nil || !witness.Available || witness.ReceiptSHA256 != got.ReceiptSHA256 || witness.ReportNonce != got.Nonce {
				t.Fatalf("writer did not recover its exact pending witness: %+v, %v", witness, err)
			}
			if _, err := readWitness(t.Context(), scope, uuid.NewString()); !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("writer read a witness for a different enrollment generation: %v", err)
			}
		} else if witness.Available || !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("writer recovered a revoked witness: %+v, %v", witness, err)
		}
	}
	wrong, err := confirm(t.Context(), scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	wrong.AssignmentRevision--
	request := enrollmentSubmissionRequest(t, wrong, authority.openBaoSPKI, true)
	packet, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, status, err := reportClient.PostStatus(t.Context(), packet); err != nil ||
		status != http.StatusServiceUnavailable || reports.Load() != 2 {
		t.Fatalf("a stale assignment reached durable submission: %d, %v", status, err)
	}
	for _, declared := range []int64{kindidentity.BaoDatabaseEnrollmentReportLimit + 1, -1} {
		limit := kindidentity.BaoDatabaseEnrollmentReportLimit
		data := bytes.NewReader(bytes.Repeat([]byte{' '}, limit+1))
		req := httptest.NewRequest(http.MethodPost, kindidentity.BaoDatabaseEnrollmentReportPath, data)
		req.ContentLength = declared
		req.Header.Set("Content-Type", "application/json")
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
			PeerCertificates: []*x509.Certificate{platform.Leaf},
			VerifiedChains:   [][]*x509.Certificate{{platform.Leaf, platformCA.Leaf}}}
		response := enrollmentDeadlineRecorder{httptest.NewRecorder()}
		authority.ServeHTTP(response, req)
		wantUnread := 0
		if declared > 0 {
			wantUnread = int(declared)
		}
		if response.Code != http.StatusBadRequest || response.Body.Len() != 0 || data.Len() != wantUnread || reports.Load() != 2 {
			t.Fatalf("declared size %d reached submission or returned HTTP %d with %d bytes unread", declared, response.Code, data.Len())
		}
	}
	deferScope.Store(true)
	if got, err := work(t.Context()); got != nil || !errors.Is(err, dborderowner.ErrUnavailable) || position == "" {
		t.Fatalf("temporary scope failure blocked scan progress: %+v, %v", got, err)
	}
	deferScope.Store(false)
	if got, err := work(t.Context()); got != nil || err != nil || position != "" {
		t.Fatalf("scan failed to continue past deferred scope: %+v, %v", got, err)
	}
	position = "invalid.cursor"
	if got, err := work(t.Context()); got != nil || !errors.Is(err, dborderowner.ErrUnavailable) || position != "" {
		t.Fatalf("invalid cursor did not reset on retry: %+v, %v", got, err)
	}

	wire := kindidentity.BaoDatabaseControllerWorkRequest{Version: kindidentity.DatabaseEnrollmentDirectoryVersion,
		Audience: kindidentity.DatabaseEnrollmentDirectoryAudience, InstallationID: scope.InstallationID, Nonce: uuid.NewString()}
	body, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	post := func(cert tls.Certificate, method, path string, body []byte, bearer string) (int, error) {
		t.Helper()
		conn := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: runtimeRoots(serverCA),
			MinVersion: tls.VersionTLS13, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }}}
		defer conn.CloseIdleConnections()
		req, err := http.NewRequestWithContext(t.Context(), method, server.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", bearer)
		}
		resp, err := (&http.Client{Transport: conn, Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	path := kindidentity.BaoDatabaseControllerWorkPath
	wantStatus := func(cert tls.Certificate, method, path string, packet []byte, bearer string, want int) {
		t.Helper()
		if got, err := post(cert, method, path, packet, bearer); err != nil || got != want {
			t.Fatalf("%s %s returned %d, %v, want %d", method, path, got, err, want)
		}
	}
	wantStatus(candidate, http.MethodPost, "/projection", body, "", http.StatusNoContent)
	wantStatus(platform, http.MethodPost, "/projection", body, "", http.StatusNotFound)
	wantStatus(candidate, http.MethodPost, path, body, "", http.StatusForbidden)
	wantStatus(candidate, http.MethodPost, kindidentity.BaoDatabaseEnrollmentReportPath, packet, "", http.StatusForbidden)
	wantStatus(platform, http.MethodPost, kindidentity.DatabaseEnrollmentWitnessPath, packet, "", http.StatusForbidden)
	wantStatus(guardReader, http.MethodPost, kindidentity.DatabaseEnrollmentWitnessPath, packet, "", http.StatusForbidden)
	wantStatus(writer, http.MethodPost, kindidentity.BaoDatabaseEnrollmentReportPath, packet, "", http.StatusForbidden)
	wantStatus(writer, http.MethodPost, "/projection", body, "", http.StatusForbidden)
	wantStatus(guardReader, http.MethodPost, dbordereffect.CNPGKindWriterGuardStatePath, body, "", http.StatusOK)
	wantStatus(guardReader, http.MethodPost, dbordereffect.CNPGKindCreateAuditStatePath, body, "", http.StatusOK)
	wantStatus(platform, http.MethodPost, dbordereffect.CNPGKindCreateAuditStatePath, body, "", http.StatusNotFound)
	wantStatus(candidate, http.MethodPost, dbordereffect.CNPGKindCreateAuditStatePath, body, "", http.StatusForbidden)
	wantStatus(verifier, http.MethodPost, dbordereffect.CNPGKindQualificationStatePath, body, "", http.StatusOK)
	wantStatus(verifier, http.MethodPost, dbordereffect.CNPGKindWriterGuardStatePath, body, "", http.StatusForbidden)
	wantStatus(verifier, http.MethodPost, path, body, "", http.StatusForbidden)
	wantStatus(verifier, http.MethodPost, "/projection", body, "", http.StatusNotFound)
	wantStatus(guardReader, http.MethodPost, dbordereffect.CNPGKindQualificationStatePath, body, "", http.StatusForbidden)
	wantStatus(platform, http.MethodPost, dbordereffect.CNPGKindQualificationStatePath, body, "", http.StatusNotFound)
	wantStatus(guardReader, http.MethodPost, "/projection", body, "", http.StatusNotFound)
	wantStatus(guardReader, http.MethodPost, path, body, "", http.StatusForbidden)
	wantStatus(guardReader, http.MethodPost, kindidentity.BaoDatabaseEnrollmentConfirmationPath, body, "", http.StatusForbidden)
	wantStatus(guardReader, http.MethodPost, kindidentity.BaoDatabaseEnrollmentReportPath, packet, "", http.StatusForbidden)
	wantStatus(guardReader, http.MethodPost, dbordereffect.CNPGKindWriterFencePath, body, "", http.StatusNotFound)
	wantStatus(platform, http.MethodPost, dbordereffect.CNPGKindWriterGuardStatePath, body, "", http.StatusNotFound)
	wantStatus(candidate, http.MethodPost, dbordereffect.CNPGKindWriterGuardStatePath, body, "", http.StatusForbidden)
	wantStatus(platform, http.MethodGet, path, body, "", http.StatusMethodNotAllowed)
	wantStatus(platform, http.MethodPost, path+"?scope=other", body, "", http.StatusNotFound)
	wantStatus(platform, http.MethodPost, path, body, "Bearer synthetic", http.StatusForbidden)
	wantStatus(platform, http.MethodPost, path, append(bytes.Clone(body), ' '), "", http.StatusBadRequest)
	badAudience := bytes.Replace(body, []byte(wire.Audience), []byte("other"), 1)
	wantStatus(platform, http.MethodPost, path, badAudience, "", http.StatusBadRequest)
	foreign := bytes.Replace(body, []byte(wire.InstallationID), []byte("other"), 1)
	wantStatus(platform, http.MethodPost, path, foreign, "", http.StatusForbidden)
	freshActivation, err := confirm(t.Context(), scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	verifyDatabasePublicationActivationHTTPS(t, authority, freshActivation, transport, writerTransport, &deferScope)
	verifyDatabasePublicationReadsHTTPS(t, authority, freshActivation, transport, writerTransport, &deferScope)
	verifyDatabaseBindingControlHTTPS(t, authority, freshActivation, transport, writerTransport, &deferScope)
	wantStatus(platform, http.MethodPost, kindidentity.DatabaseBindingControlRequestPath, body, "", http.StatusForbidden)
	for _, path := range []string{kindidentity.DatabaseBindingControlClaimPath, kindidentity.DatabaseBindingControlCompletePath} {
		wantStatus(writer, http.MethodPost, path, body, "", http.StatusForbidden)
		wantStatus(guardReader, http.MethodPost, path, body, "", http.StatusForbidden)
	}

	for _, path := range []string{kindidentity.DatabasePublicationReadClaimPath, kindidentity.DatabasePublicationReadDonePath} {
		wantStatus(platform, http.MethodPost, path, body, "", http.StatusForbidden)
		wantStatus(guardReader, http.MethodPost, path, body, "", http.StatusForbidden)
	}
	for _, path := range []string{kindidentity.BaoDatabaseInitialBindingPath, dborderbridge.NativePublicationConfirmationPath, kindidentity.DatabasePublicationCurrentPath} {
		wantStatus(writer, http.MethodPost, path, body, "", http.StatusForbidden)
		wantStatus(candidate, http.MethodPost, path, body, "", http.StatusForbidden)
	}
	for _, path := range []string{kindidentity.DatabasePublicationActivationDonePath, kindidentity.DatabasePublicationActivationPullPath} {
		wantStatus(platform, http.MethodPost, path, body, "", http.StatusForbidden)
		wantStatus(guardReader, http.MethodPost, path, body, "", http.StatusForbidden)
	}
	wantStatus(candidate, http.MethodPost, kindidentity.BaoDatabasePublicationActivationPath, body, "", http.StatusForbidden)
	wantStatus(writer, http.MethodPost, kindidentity.BaoDatabasePublicationActivationPath, body, "", http.StatusForbidden)

	renewed := newEnrollmentTestCertificate(t, &platformCA, kindidentity.DatabaseEnrollmentDirectoryClientURI, 21, platform.PrivateKey.(ed25519.PrivateKey))
	wantStatus(renewed, http.MethodPost, path, body, "", http.StatusOK)
	for _, cert := range []tls.Certificate{
		newEnrollmentTestCertificate(t, &platformCA, kindidentity.DatabaseEnrollmentDirectoryClientURI, 22, nil),
		newEnrollmentTestCertificate(t, &candidateCA, kindidentity.DatabaseEnrollmentDirectoryClientURI, 23, platform.PrivateKey.(ed25519.PrivateKey)),
		newEnrollmentTestCertificate(t, &platformCA, "spiffe://test/projection-client", 24, platform.PrivateKey.(ed25519.PrivateKey)),
		newEnrollmentTestCertificate(t, &platformCA, dbordereffect.CNPGKindWriterGuardReaderURI, 25, platform.PrivateKey.(ed25519.PrivateKey)),
		newEnrollmentTestCertificate(t, &candidateCA, dbordereffect.CNPGKindWriterGuardReaderURI, 26, guardReader.PrivateKey.(ed25519.PrivateKey)),
	} {
		if got, err := post(cert, http.MethodPost, path, body, ""); err == nil || got != 0 {
			t.Fatalf("TLS accepted an unauthorized chain, pin or URI: certificate %v, status %d", cert.Leaf.SerialNumber, got)
		}
	}
}

type enrollmentDeadlineRecorder struct{ *httptest.ResponseRecorder }

func (enrollmentDeadlineRecorder) SetReadDeadline(time.Time) error { return nil }

func enrollmentSubmissionRequest(t *testing.T, fact kindidentity.DatabaseEnrollmentConfirmation, server [sha256.Size]byte,
	available bool,
) kindidentity.BaoDatabaseEnrollmentReportRequest {
	t.Helper()
	scope, generation := fact.Scope, fact.EnrollmentGeneration
	names, err := dbordereffect.DatabaseEnrollmentNames(scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	manifest, planDigest, err := kindidentity.DatabaseKubernetesEnrollmentManifest(scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	receipt := kindidentity.DatabaseEnrollmentReceipt{Version: kindidentity.DatabaseEnrollmentKubernetesVersion, Scope: scope,
		Generation: generation, Namespace: names.Namespace, NamespaceID: "vault-namespace",
		PrimaryMount: databaseidentity.OpenBaoPrimaryMount, PrimaryAccessor: "kv_primary",
		BindingMount: databaseidentity.OpenBaoBindingMount, BindingAccessor: "kv_binding",
		AuthMount: kindidentity.FoundationAuthMount, AuthMountAccessor: "auth_kubernetes_enrolled",
		OrderPrefix: names.OrderPrefix, PlanSHA256: planDigest, Kubernetes: &manifest}
	digest, err := kindidentity.DatabaseEnrollmentReceiptSHA256(receipt)
	if err != nil {
		t.Fatal(err)
	}
	basis := fact
	basis.ObservedAt, basis.ValidUntil = time.Time{}, time.Time{}
	body, err := json.Marshal(basis)
	if err != nil {
		t.Fatal(err)
	}
	nonce := uuid.NewString()
	return kindidentity.BaoDatabaseEnrollmentReportRequest{Version: receipt.Version, Nonce: nonce, Receipt: receipt,
		Assignment: fact, OpenBaoServerSPKISHA256: server,
		FoundationAudit: kindidentity.BaoDatabaseFoundationAuditWitness{ReportNonce: nonce, DeviceID: "mvp",
			Namespace: receipt.Namespace, NamespaceID: receipt.NamespaceID, BindingMount: receipt.BindingMount, BindingAccessor: receipt.BindingAccessor,
			ReceiptSHA256: digest, OpenBaoServerSPKISHA256: server, ObservedAt: time.Now().UTC(), Available: available,
			AssignmentSHA256: sha256.Sum256(append([]byte("iori/database/openbao/foundation-audit-assignment/v2\x00"), body...)),
		},
	}
}

type testEnrollmentReader struct {
	addresses  []store.Address
	generation string
	scope      dborderowner.Scope
}

func (r *testEnrollmentReader) ListCandidates(_ context.Context, after store.Address, limit int) ([]store.Address, error) {
	if after == (store.Address{}) {
		return slices.Clone(r.addresses[:limit]), nil
	}
	if after == r.addresses[0] {
		return slices.Clone(r.addresses[1:]), nil
	}
	return nil, dborderowner.ErrInvalid
}

func (r *testEnrollmentReader) Resolve(ctx context.Context, scope dborderowner.Scope, confirm dborderowner.ScopeDirectoryConfirm) (dborderowner.ScopeEnrollmentObservation, error) {
	start := time.Now().UTC()
	deadline, _ := ctx.Deadline()
	for range 2 {
		until, err := confirm(ctx, scope)
		if err != nil {
			return dborderowner.ScopeEnrollmentObservation{}, err
		}
		if until.Before(deadline) {
			deadline = until
		}
	}
	if scope != r.scope {
		return dborderowner.ScopeEnrollmentObservation{}, dborderowner.ErrDenied
	}
	return dborderowner.ScopeEnrollmentObservation{Scope: scope, OpenBaoGeneration: r.generation,
		WALGeneration: 4, ObservedAt: start, ValidUntil: deadline.UTC()}, nil
}

func enrollmentDirectoryTarget(t *testing.T, address store.Address) *ioriv1.ControllerTarget {
	t.Helper()
	desired := &ioriv1.ApplicationSpec{SchemaVersion: "2", DatabaseRequests: []*ioriv1.DatabaseRequest{{Id: "primary", Class: spec.DatabaseClassPostgresSmall}},
		Components: []*ioriv1.ComponentSpec{{ComponentId: "web", Kind: "web", Image: "registry.example/catalog@sha256:" + strings.Repeat("a", 64),
			ContainerPort: proto.Int32(8080), ReadinessProbe: &ioriv1.Probe{Path: "/ready", Port: 8080}}}}
	normalized, err := spec.NormalizeV1(desired, spec.Version4)
	if err != nil {
		t.Fatal(err)
	}
	_, targetDigest, ok := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "workloads", TargetID: "workload"}})
	if !ok {
		t.Fatal("invalid target inventory fixture")
	}
	return &ioriv1.ControllerTarget{
		PlanState: "usable", ProtectedTargetsDigest: targetDigest,
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: "workload"}},
		Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 1, Revision: proto.Int64(7), Address: &ioriv1.EnvironmentAddress{
			AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
		}},
		Current: &ioriv1.SpecSnapshot{Revision: 7, Spec: normalized.Spec, NormalizationVersion: spec.Version4, SpecDigest: normalized.Digest,
			ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: "web", Fingerprint: normalized.ComponentFingerprints["web"]}}},
		TrustedBuildState: &ioriv1.TrustedBuildState{Mode: "base", AssignmentGeneration: 1,
			RequiredPlatforms: []string{"linux/amd64"}, TransitionOpen: proto.Bool(false)},
		LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{ClusterId: "iori-kind", Audience: "https://openbao.example/workload",
			ServiceAccountId: "sva00000000000000002", ClientId: "soc00000000000000001",
			ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))},
	}
}

func newEnrollmentTestCertificate(t *testing.T, ca *tls.Certificate, uri string, serial int64, key ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	if key == nil {
		var err error
		_, key, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	parent, signer := template, key
	if ca == nil {
		template.IsCA, template.BasicConstraintsValid, template.KeyUsage = true, true, x509.KeyUsageCertSign
	} else {
		identity, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = []*url.URL{identity}
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		if uri == kindidentity.DatabaseEnrollmentDirectoryServerURI {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		}
		parent, signer = ca.Leaf, ca.PrivateKey.(ed25519.PrivateKey)
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, Leaf: leaf, PrivateKey: key}
}
