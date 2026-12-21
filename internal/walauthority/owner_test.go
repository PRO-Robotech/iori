// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	testOwnerCaller = "spiffe://infra.example/iori"
	testOwnerNonce  = "1628f093-9364-49dc-a071-6a028b2ddcb1"
)

type admissionReaderFunc func(context.Context, string) (Admission, error)

func (f admissionReaderFunc) CurrentAdmission(ctx context.Context, installation string) (Admission, error) {
	return f(ctx, installation)
}

type streamObserverFunc func(context.Context, Admission) ([]StreamObservation, error)

func (f streamObserverFunc) ObserveStreams(ctx context.Context, admission Admission) ([]StreamObservation, error) {
	return f(ctx, admission)
}

func testOwnerConfig() OwnerConfig {
	return OwnerConfig{InstallationID: testInstallation, CallerURI: testOwnerCaller}
}

func testAdmission() Admission {
	return Admission{
		InstallationID: testInstallation, Revision: 89, Generation: 23, Active: true,
		Primary: testPrimary(), PrimaryPeerIdentity: "primary-eu-east-credential",
		Standby: StandbyAdmission{
			ApplicationName: "remote-west", Channel: testChannel, PeerIdentity: "remote-west-credential", Remote: true,
		},
	}
}

func testStreamObservation(admission Admission) StreamObservation {
	return StreamObservation{
		ObservedAt: time.Now(), Generation: admission.Generation, Primary: admission.Primary,
		PrimaryPeerIdentity: admission.PrimaryPeerIdentity, StandbyPeerIdentity: admission.Standby.PeerIdentity,
		ApplicationName: admission.Standby.ApplicationName, Channel: admission.Standby.Channel,
		SystemIdentifier: admission.Primary.SystemIdentifier, Timeline: admission.Primary.Timeline, FlushLSN: "B/10",
	}
}

func testOwnerPacket(phase string) wireRequest {
	packet := wireRequest{
		Version: wireVersion, InstallationID: testInstallation, RequestID: testOwnerNonce,
		Phase: phase, Primary: wirePrimary(testPrimary()),
	}
	if phase == confirmPhase {
		packet.Generation, packet.StandbyChannel, packet.InsertLSN = "23", testChannel, "A/FFFFFFF0"
	}
	return packet
}

func stableTestAdmission(_ context.Context, _ string) (Admission, error) {
	return testAdmission(), nil
}

func stableTestStream(_ context.Context, a Admission) ([]StreamObservation, error) {
	return []StreamObservation{testStreamObservation(a)}, nil
}

func mustTestOwner(t *testing.T, config OwnerConfig, reader AdmissionReader, observer StreamObserver) http.Handler {
	t.Helper()
	handler, err := NewOwner(config, reader, observer)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func testOwnerTLS(t *testing.T, ca authorityTestCA) *tls.ConnectionState {
	t.Helper()
	client := ca.issue(t, x509.ExtKeyUsageClientAuth, "", testOwnerCaller)
	leaf, err := x509.ParseCertificate(client.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{
		HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains: [][]*x509.Certificate{{leaf, ca.cert}},
	}
}

func testOwnerBody(t *testing.T, packet wireRequest) string {
	t.Helper()
	body, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func testOwnerRequest(ctx context.Context, state *tls.ConnectionState, body string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, verifyPath, strings.NewReader(body))
	r.TLS = state
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestWALOwnerClientRoundTrip(t *testing.T) {
	admission := testAdmission()
	calls := make(chan string, 8)
	handler := mustTestOwner(t, testOwnerConfig(),
		admissionReaderFunc(func(_ context.Context, installation string) (Admission, error) {
			if installation != testInstallation {
				t.Errorf("wrong admission scope %q", installation)
			}
			calls <- "read"
			return admission, nil
		}),
		streamObserverFunc(func(ctx context.Context, current Admission) ([]StreamObservation, error) {
			if current != admission {
				t.Errorf("observer received %+v", current)
			}
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > defaultTimeout {
				t.Errorf("observer deadline %v, present %v", deadline, ok)
			}
			calls <- "observe"
			return stableTestStream(ctx, current)
		}),
	)
	client := testClient(t, handler.ServeHTTP)
	approval, err := client.Open(t.Context(), admission.Primary)
	want := store.WALApproval{Generation: admission.Generation, Primary: admission.Primary, Standby: admission.Standby.Channel}
	if err != nil || approval != want {
		t.Fatalf("Open = %+v, %v; want %+v", approval, err, want)
	}
	if err := client.Confirm(t.Context(), approval, store.WALBoundary{Primary: admission.Primary, InsertLSN: "A/FFFFFFF0"}); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	close(calls)
	var got []string
	for call := range calls {
		got = append(got, call)
	}
	if want := []string{"read", "observe", "read", "read", "observe", "read"}; !slices.Equal(got, want) {
		t.Fatalf("calls = %v; want %v", got, want)
	}
}

func TestWALKindOwnerClientRoundTrip(t *testing.T) {
	for _, test := range []struct {
		name                        string
		ownerProfile, clientProfile Profile
		wantOpen, wantConfirm       error
	}{
		{name: "owner must opt in", clientProfile: ProfileKindSingleNode, wantOpen: errUnavailable},
		{name: "client must opt in", ownerProfile: ProfileKindSingleNode, wantOpen: errInvalidResponse},
		{name: "both opt in", ownerProfile: ProfileKindSingleNode, clientProfile: ProfileKindSingleNode},
		{name: "both opt in but flush too short", ownerProfile: ProfileKindSingleNode, clientProfile: ProfileKindSingleNode, wantConfirm: errUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			admission := testAdmission()
			admission.Profile = ProfileKindSingleNode
			admission.Standby.Channel = "_cnpg_iori_postgres_2"
			admission.Standby.Remote = false
			config := testOwnerConfig()
			config.Profile = test.ownerProfile
			handler := mustTestOwner(t, config,
				admissionReaderFunc(func(context.Context, string) (Admission, error) { return admission, nil }),
				streamObserverFunc(func(_ context.Context, current Admission) ([]StreamObservation, error) {
					if config.Profile != ProfileKindSingleNode {
						t.Error("the production owner observed a Kind stream")
					}
					observed := testStreamObservation(current)
					if test.wantConfirm != nil {
						observed.FlushLSN = "A/FFFFFFEF"
					}
					return []StreamObservation{observed}, nil
				}),
			)
			client := testClientForProfile(t, test.clientProfile, handler.ServeHTTP)
			approval, err := client.Open(t.Context(), admission.Primary)
			if !errors.Is(err, test.wantOpen) {
				t.Fatalf("Open = %+v, %v, want %v", approval, err, test.wantOpen)
			}
			if test.wantOpen != nil {
				if approval != (store.WALApproval{}) {
					t.Fatalf("refused Open returned %+v", approval)
				}
				return
			}
			if approval.Generation != admission.Generation || approval.Standby != admission.Standby.Channel {
				t.Fatalf("unexpected Kind approval: %+v", approval)
			}
			boundary := store.WALBoundary{Primary: admission.Primary, InsertLSN: "A/FFFFFFF0"}
			if err := client.Confirm(t.Context(), approval, boundary); !errors.Is(err, test.wantConfirm) {
				t.Fatalf("Confirm = %v, want %v", err, test.wantConfirm)
			}
		})
	}
}

func TestWALOwnerAuthenticatesExactTLSCaller(t *testing.T) {
	ca, foreignCA := newAuthorityTestCA(t), newAuthorityTestCA(t)
	const (
		databaseReader       = "spiffe://infra.example/ns/prt-iori/sa/iori-database-reference-owner"
		leaseSigner          = "spiffe://infra.example/ns/prt-iori/sa/iori-openbao-binding-lease"
		leaseManager         = "spiffe://infra.example/ns/prt-iori/sa/iori-openbao-binding-lease-manager"
		vaultRoute           = "spiffe://infra.example/ns/prt-iori/sa/iori-vault-route"
		projectionProof      = "spiffe://infra.example/ns/prt-iori/sa/iori-vault-projection-proof"
		projectionReconciler = "spiffe://infra.example/ns/prt-iori/sa/iori-vault-projection-reconcile"
	)
	readerCert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", databaseReader)
	signerCert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", leaseSigner)
	managerCert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", leaseManager)
	routeCert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", vaultRoute)
	proofCert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", projectionProof)
	reconcilerCert := ca.issue(t, x509.ExtKeyUsageClientAuth, "", projectionReconciler)
	config := testOwnerConfig()
	config.AllowedCallers = []OwnerCaller{
		testPinnedWALCaller(t, databaseReader, readerCert), testPinnedWALCaller(t, leaseSigner, signerCert),
		testPinnedWALCaller(t, vaultRoute, routeCert),
		testPinnedWALCaller(t, projectionProof, proofCert), testPinnedWALCaller(t, projectionReconciler, reconcilerCert),
	}
	var reads atomic.Int32
	handler := mustTestOwner(t, config,
		admissionReaderFunc(func(ctx context.Context, scope string) (Admission, error) {
			reads.Add(1)
			return stableTestAdmission(ctx, scope)
		}), streamObserverFunc(stableTestStream),
	)
	server := startTestServer(t, ca, ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", testPeer),
		tls.RequireAndVerifyClientCert, handler.ServeHTTP)
	packet := testOwnerBody(t, testOwnerPacket(openPhase))
	for _, tt := range []struct {
		name string
		cert tls.Certificate
		want int
	}{
		{"no certificate", tls.Certificate{}, 0},
		{"untrusted CA with exact URI", foreignCA.issue(t, x509.ExtKeyUsageClientAuth, "", testOwnerCaller), 0},
		{"same issuer different caller", ca.issue(t, x509.ExtKeyUsageClientAuth, "", testOwnerCaller+"-other"), http.StatusForbidden},
		{"same issuer ambiguous identity", ca.issue(t, x509.ExtKeyUsageClientAuth, "", testOwnerCaller, testPeer), http.StatusForbidden},
		{"same issuer noncanonical identity", ca.issue(t, x509.ExtKeyUsageClientAuth, "", testOwnerCaller+"#"), http.StatusForbidden},
		{"exact caller", ca.issue(t, x509.ExtKeyUsageClientAuth, "", testOwnerCaller), http.StatusOK},
		{"pinned database reader", readerCert, http.StatusOK},
		{"pinned lease signer", signerCert, http.StatusOK},
		{"retired lease manager", managerCert, http.StatusForbidden},
		{"pinned Vault route", routeCert, http.StatusOK},
		{"pinned projection proof reader", proofCert, http.StatusOK},
		{"pinned projection reconciler", reconcilerCert, http.StatusOK},
		{"projection proof key with reconciler URI", reissueWALCaller(t, ca, proofCert, projectionReconciler), http.StatusForbidden},
		{"projection reconciler key with proof URI", reissueWALCaller(t, ca, reconcilerCert, projectionProof), http.StatusForbidden},
		{"reader URI with another key", ca.issue(t, x509.ExtKeyUsageClientAuth, "", databaseReader), http.StatusForbidden},
		{"reader key with another role URI", reissueWALCaller(t, ca, readerCert, leaseSigner), http.StatusForbidden},
		{"reader key with multiple URI SANs", reissueWALCaller(t, ca, readerCert, databaseReader, leaseSigner), http.StatusForbidden},
		{"exact reader URI and key from another CA", reissueWALCaller(t, foreignCA, readerCert, databaseReader), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			transport := server.Client().Transport.(*http.Transport).Clone()
			defer transport.CloseIdleConnections()
			if len(tt.cert.Certificate) != 0 {
				transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &tt.cert, nil
				}
			}
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+verifyPath, strings.NewReader(packet))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Forwarded-Client-Cert", testOwnerCaller)
			response, err := (&http.Client{Transport: transport}).Do(r)
			if err != nil && tt.want == 0 {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			_, _ = io.Copy(io.Discard, response.Body)
			if response.StatusCode != tt.want {
				t.Fatalf("status = %d; want %d", response.StatusCode, tt.want)
			}
		})
	}
	if count := reads.Load(); count != 12 {
		t.Fatalf("quorum reads = %d; want 12 for the six admitted callers", count)
	}
}

func TestWALOwnerRestrictsCNPGQualificationCaptureToItsInstalledPin(t *testing.T) {
	testWALOwnerRestrictsPinnedKindCaller(t, QualificationCaptureRole, QualificationCaptureURI)
}

func TestWALOwnerRestrictsMigrationStagingToItsInstalledPin(t *testing.T) {
	testWALOwnerRestrictsPinnedKindCaller(t, MigrationStageIssuerRole, MigrationStageIssuerURI)
}

func testWALOwnerRestrictsPinnedKindCaller(t *testing.T, role, uri string) {
	t.Helper()
	ca := newAuthorityTestCA(t)
	certificate := ca.issue(t, x509.ExtKeyUsageClientAuth, "", uri)
	pinned := testPinnedWALCaller(t, uri, certificate)
	pinned.Role = role
	config := testOwnerConfig()
	config.Profile = ProfileKindSingleNode
	config.AllowedCallers = []OwnerCaller{pinned}
	admission := testAdmission()
	admission.Profile = ProfileKindSingleNode
	admission.Standby.Channel = "_cnpg_iori_postgres_2"
	admission.Standby.Remote = false
	reader := admissionReaderFunc(func(context.Context, string) (Admission, error) { return admission, nil })
	observer := streamObserverFunc(stableTestStream)
	owner := mustTestOwner(t, config, reader, observer)
	server := startTestServer(t, ca, ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", testPeer),
		tls.RequireAndVerifyClientCert, owner.ServeHTTP)
	for _, trial := range []struct {
		phase string
		cert  tls.Certificate
		want  int
	}{
		{openPhase, certificate, http.StatusOK},
		{confirmPhase, certificate, http.StatusOK},
		{"write", certificate, http.StatusBadRequest},
		{openPhase, ca.issue(t, x509.ExtKeyUsageClientAuth, "", uri), http.StatusForbidden},
		{openPhase, reissueWALCaller(t, ca, certificate, uri+"-other"), http.StatusForbidden},
	} {
		packet := testOwnerPacket(trial.phase)
		if trial.phase == confirmPhase {
			packet.StandbyChannel = admission.Standby.Channel
		}
		transport := server.Client().Transport.(*http.Transport).Clone()
		transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &trial.cert, nil
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+verifyPath,
			strings.NewReader(testOwnerBody(t, packet)))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := (&http.Client{Transport: transport}).Do(request)
		transport.CloseIdleConnections()
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != trial.want {
			t.Fatalf("%s WAL %s status = %d, want %d", role, trial.phase, response.StatusCode, trial.want)
		}
	}
	original := config
	config.AllowedCallers = []OwnerCaller{{URI: pinned.URI, SPKISHA256: pinned.SPKISHA256, Role: "proxy"}}
	if _, err := NewOwner(config, reader, observer); !errors.Is(err, errInvalidConfig) {
		t.Fatalf("reserved WAL URI accepted in another role: %v", err)
	}
	config = original
	config.Profile = ProfileProduction
	if _, err := NewOwner(config, reader, observer); !errors.Is(err, errInvalidConfig) {
		t.Fatalf("Kind WAL peer accepted in a different profile: %v", err)
	}
	config = original
	config.CallerURI = uri
	config.AllowedCallers = nil
	if _, err := NewOwner(config, reader, observer); !errors.Is(err, errInvalidConfig) {
		t.Fatalf("%s URI acquired the unpinned primary role: %v", role, err)
	}
}

func testPinnedWALCaller(t *testing.T, uri string, certificate tls.Certificate) OwnerCaller {
	t.Helper()
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return OwnerCaller{URI: uri, SPKISHA256: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}
}

func reissueWALCaller(t *testing.T, ca authorityTestCA, existing tls.Certificate, names ...string) tls.Certificate {
	t.Helper()
	key := existing.PrivateKey.(ed25519.PrivateKey)
	template := &x509.Certificate{
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	for _, name := range names {
		uri, err := url.Parse(name)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, uri)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
}

func TestWALOwnerRejectsInvalidAdditionalCallers(t *testing.T) {
	reader := OwnerCaller{URI: "spiffe://infra.example/reader", SPKISHA256: sha256.Sum256([]byte("reader key"))}
	signer := OwnerCaller{URI: "spiffe://infra.example/signer", SPKISHA256: sha256.Sum256([]byte("signer key"))}
	manager := OwnerCaller{URI: "spiffe://infra.example/manager", SPKISHA256: sha256.Sum256([]byte("manager key"))}
	route := OwnerCaller{URI: "spiffe://infra.example/vault-route", SPKISHA256: sha256.Sum256([]byte("route key"))}
	proof := OwnerCaller{URI: "spiffe://infra.example/projection-proof", SPKISHA256: sha256.Sum256([]byte("proof key"))}
	reconciler := OwnerCaller{URI: "spiffe://infra.example/projection-reconcile", SPKISHA256: sha256.Sum256([]byte("reconcile key"))}
	fence := OwnerCaller{URI: "spiffe://infra.example/workload-fence-readback", SPKISHA256: sha256.Sum256([]byte("fence key"))}
	other := OwnerCaller{URI: "spiffe://infra.example/other", SPKISHA256: sha256.Sum256([]byte("other key"))}
	for name, callers := range map[string][]OwnerCaller{
		"missing pin":       {{URI: reader.URI}},
		"invalid URI":       {{URI: "spiffe://infra.example/reader#", SPKISHA256: reader.SPKISHA256}},
		"reuse initial URI": {{URI: testOwnerCaller, SPKISHA256: reader.SPKISHA256}},
		"duplicate URI":     {reader, {URI: reader.URI, SPKISHA256: signer.SPKISHA256}},
		"duplicate pin":     {reader, {URI: signer.URI, SPKISHA256: reader.SPKISHA256}},
		"too many callers":  {reader, signer, manager, route, proof, reconciler, fence, other},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testOwnerConfig()
			cfg.AllowedCallers = callers
			if owner, err := NewOwner(cfg, admissionReaderFunc(stableTestAdmission), streamObserverFunc(stableTestStream)); owner != nil || !errors.Is(err, errInvalidConfig) {
				t.Fatalf("invalid caller policy returned %T, %v", owner, err)
			}
		})
	}
}

func TestWALOwnerRejectsMalformedOrOutOfScopeRequests(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	open := testOwnerBody(t, testOwnerPacket(openPhase))
	confirm := testOwnerBody(t, testOwnerPacket(confirmPhase))
	handler := mustTestOwner(t, testOwnerConfig(),
		admissionReaderFunc(func(context.Context, string) (Admission, error) {
			t.Error("invalid request reached admission reader")
			return Admission{}, errors.New("unexpected read")
		}), streamObserverFunc(stableTestStream),
	)
	for _, tt := range []struct {
		name  string
		body  string
		alter func(*http.Request)
		want  int
	}{
		{"unverified TLS", open, func(r *http.Request) { r.TLS = &tls.ConnectionState{PeerCertificates: state.PeerCertificates} }, http.StatusForbidden},
		{"plain HTTP", open, func(r *http.Request) { r.TLS = nil }, http.StatusForbidden},
		{"query", open, func(r *http.Request) { r.URL.RawQuery = "q=1" }, http.StatusNotFound},
		{"empty query", open, func(r *http.Request) { r.URL.ForceQuery = true }, http.StatusNotFound},
		{"encoded path", open, func(r *http.Request) { r.URL.RawPath = "/v1/wal/%76erify" }, http.StatusNotFound},
		{"wrong method", open, func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed},
		{"media type", open, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType},
		{"media parameter", open, func(r *http.Request) { r.Header.Set("Content-Type", "application/json; level=1") }, http.StatusUnsupportedMediaType},
		{"duplicate media type", open, func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, http.StatusUnsupportedMediaType},
		{"encoding", open, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusUnsupportedMediaType},
		{"oversized", open + strings.Repeat(" ", maxRequestBytes), nil, http.StatusRequestEntityTooLarge},
		{"other installation", strings.Replace(open, testInstallation, "other", 1), nil, http.StatusForbidden},
		{"version", strings.Replace(open, `"version":1`, `"version":2`, 1), nil, http.StatusBadRequest},
		{"unsupported phase", strings.Replace(open, `"open"`, `"write"`, 1), nil, http.StatusBadRequest},
		{"invalid nonce", strings.Replace(open, testOwnerNonce, "not-a-uuid", 1), nil, http.StatusBadRequest},
		{"alternate nonce spelling", strings.Replace(open, testOwnerNonce, strings.ToUpper(testOwnerNonce), 1), nil, http.StatusBadRequest},
		{"invalid UTF-8", strings.Replace(open, testInstallation, "\xff", 1), nil, http.StatusBadRequest},
		{"unknown field", `{"extra":true,` + open[1:], nil, http.StatusBadRequest},
		{"duplicate field", `{"version":1,` + open[1:], nil, http.StatusBadRequest},
		{"duplicate phase", `{"phase":"open",` + open[1:], nil, http.StatusBadRequest},
		{"alternate property case", strings.Replace(open, `"requestId"`, `"RequestId"`, 1), nil, http.StatusBadRequest},
		{"second value", open + ` {}`, nil, http.StatusBadRequest},
		{"omitted primary field", strings.Replace(open, `"recovery":false,`, "", 1), nil, http.StatusBadRequest},
		{"duplicate nested field", strings.Replace(open, `"recovery":false,`, `"recovery":false,"recovery":false,`, 1), nil, http.StatusBadRequest},
		{"null nested field", strings.Replace(open, `"recovery":false`, `"recovery":null`, 1), nil, http.StatusBadRequest},
		{"primary in recovery", strings.Replace(open, `"recovery":false`, `"recovery":true`, 1), nil, http.StatusBadRequest},
		{"open has confirm field", `{"generation":"",` + open[1:], nil, http.StatusBadRequest},
		{"confirm missing generation", strings.Replace(open, `"open"`, `"confirm"`, 1), nil, http.StatusBadRequest},
		{"nondecimal generation", strings.Replace(confirm, `"23"`, `"0x17"`, 1), nil, http.StatusBadRequest},
		{"noncanonical generation", strings.Replace(confirm, `"23"`, `"023"`, 1), nil, http.StatusBadRequest},
		{"noncanonical system ID", strings.Replace(open, testPrimary().SystemIdentifier, "001", 1), nil, http.StatusBadRequest},
		{"invalid boundary", strings.Replace(confirm, "A/FFFFFFF0", "A/FFFFFFFFF", 1), nil, http.StatusBadRequest},
		{"zero boundary", strings.Replace(confirm, "A/FFFFFFF0", "0/0", 1), nil, http.StatusBadRequest},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := testOwnerRequest(t.Context(), state, tt.body)
			if tt.alter != nil {
				tt.alter(r)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tt.want || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response = %d %s; want %d and no-store", w.Code, w.Body.String(), tt.want)
			}
		})
	}
}

func TestWALOwnerRequestBodyLimit(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	open := testOwnerBody(t, testOwnerPacket(openPhase))
	atLimit := open + strings.Repeat(" ", maxRequestBytes-len(open))
	overLimit := atLimit + strings.Repeat(" ", 32)
	for _, tt := range []struct {
		name          string
		body          string
		contentLength int64
		alter         func(*http.Request)
		readError     error
		wantCode      int
		wantBody      string
		wantRead      int
	}{
		{
			name: "declared size exceeds limit", body: overLimit, contentLength: int64(len(overLimit)),
			wantCode: http.StatusRequestEntityTooLarge, wantBody: "request too large\n",
		},
		{
			name: "stream exceeds limit", body: overLimit, contentLength: -1,
			wantCode: http.StatusRequestEntityTooLarge, wantBody: "request too large\n", wantRead: maxRequestBytes + 1,
		},
		{
			name: "declared body at limit", body: atLimit, contentLength: maxRequestBytes,
			wantCode: http.StatusOK, wantRead: maxRequestBytes,
		},
		{
			name: "stream at limit", body: atLimit, contentLength: -1,
			wantCode: http.StatusOK, wantRead: maxRequestBytes,
		},
		{
			name: "other read error", body: open, contentLength: -1, readError: io.ErrUnexpectedEOF,
			wantCode: http.StatusBadRequest, wantBody: "invalid WAL request\n", wantRead: len(open),
		},
		{
			name: "authorization precedes body limit", body: overLimit, contentLength: int64(len(overLimit)),
			alter: func(r *http.Request) { r.TLS = nil }, wantCode: http.StatusForbidden, wantBody: "forbidden\n",
		},
		{
			name: "media type precedes body limit", body: overLimit, contentLength: int64(len(overLimit)),
			alter:    func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
			wantCode: http.StatusUnsupportedMediaType, wantBody: "unsupported media type\n",
		},
		{
			name: "missing body", alter: func(r *http.Request) { r.Body = nil },
			wantCode: http.StatusBadRequest, wantBody: "invalid WAL request\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var backendCalled bool
			handler := mustTestOwner(t, testOwnerConfig(),
				admissionReaderFunc(func(ctx context.Context, scope string) (Admission, error) {
					backendCalled = true
					return stableTestAdmission(ctx, scope)
				}),
				streamObserverFunc(func(ctx context.Context, admission Admission) ([]StreamObservation, error) {
					backendCalled = true
					return stableTestStream(ctx, admission)
				}),
			)
			source := strings.NewReader(tt.body)
			var body io.Reader = source
			if tt.readError != nil {
				body = io.MultiReader(body, iotest.ErrReader(tt.readError))
			}
			r := testOwnerRequest(t.Context(), state, "")
			r.Body = io.NopCloser(body)
			r.ContentLength = tt.contentLength
			if tt.alter != nil {
				tt.alter(r)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tt.wantCode || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response = %d %q; want %d and no-store", w.Code, w.Body.String(), tt.wantCode)
			}
			if tt.wantBody != "" && (w.Body.String() != tt.wantBody || w.Header().Get("Content-Type") != "text/plain; charset=utf-8") {
				t.Fatalf("error response = %q %q; want plain text %q", w.Header().Get("Content-Type"), w.Body.String(), tt.wantBody)
			}
			if tt.wantCode == http.StatusRequestEntityTooLarge && tt.contentLength > maxRequestBytes && w.Header().Get("Connection") != "close" {
				t.Error("over-limit declared size must close the HTTP/1.1 connection")
			}
			if read := len(tt.body) - source.Len(); read != tt.wantRead {
				t.Errorf("read %d bytes; want %d", read, tt.wantRead)
			}
			if backendCalled != (tt.wantCode == http.StatusOK) {
				t.Errorf("backend called = %t; want %t", backendCalled, tt.wantCode == http.StatusOK)
			}
		})
	}
}

func TestWALOwnerRequiresExactPhysicalStream(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	confirm := testOwnerBody(t, testOwnerPacket(confirmPhase))
	for _, tt := range []struct {
		name   string
		change func(StreamObservation) ([]StreamObservation, error)
	}{
		{"no sender", func(StreamObservation) ([]StreamObservation, error) { return nil, nil }},
		{"ambiguous sender", func(s StreamObservation) ([]StreamObservation, error) { return []StreamObservation{s, s}, nil }},
		{"observation unavailable", func(s StreamObservation) ([]StreamObservation, error) {
			return []StreamObservation{s}, errors.New("sensitive upstream failure")
		}},
		{"stale observation", mutateOwnerObservation(func(s *StreamObservation) { s.ObservedAt = time.Now().Add(-time.Minute) })},
		{"future observation", mutateOwnerObservation(func(s *StreamObservation) { s.ObservedAt = time.Now().Add(time.Minute) })},
		{"wrong generation", mutateOwnerObservation(func(s *StreamObservation) { s.Generation-- })},
		{"wrong primary peer", mutateOwnerObservation(func(s *StreamObservation) { s.PrimaryPeerIdentity = "different" })},
		{"wrong primary SQL session", mutateOwnerObservation(func(s *StreamObservation) { s.Primary.ServerAddress = "10.1.2.9" })},
		{"wrong standby peer with exact application name", mutateOwnerObservation(func(s *StreamObservation) { s.StandbyPeerIdentity = "different" })},
		{"missing standby peer with exact application name", mutateOwnerObservation(func(s *StreamObservation) { s.StandbyPeerIdentity = "" })},
		{"wrong standby application name", mutateOwnerObservation(func(s *StreamObservation) { s.ApplicationName = "different" })},
		{"wrong channel", mutateOwnerObservation(func(s *StreamObservation) { s.Channel = "different" })},
		{"different system identifier", mutateOwnerObservation(func(s *StreamObservation) { s.SystemIdentifier = "1234" })},
		{"different timeline", mutateOwnerObservation(func(s *StreamObservation) { s.Timeline = "0000000B" })},
		{"short flush", mutateOwnerObservation(func(s *StreamObservation) { s.FlushLSN = "A/FFFFFFEF" })},
		{"invalid flush", mutateOwnerObservation(func(s *StreamObservation) { s.FlushLSN = "B/NOTHEX" })},
		{"missing flush", mutateOwnerObservation(func(s *StreamObservation) { s.FlushLSN = "" })},
	} {
		t.Run(tt.name, func(t *testing.T) {
			handler := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(stableTestAdmission),
				streamObserverFunc(func(_ context.Context, a Admission) ([]StreamObservation, error) {
					return tt.change(testStreamObservation(a))
				}),
			)
			assertOwnerDenial(t, handler, testOwnerRequest(t.Context(), state, confirm))
		})
	}
}

func TestWALOwnerRejectsExpiredTLSOnAnEstablishedConnection(t *testing.T) {
	body := testOwnerBody(t, testOwnerPacket(openPhase))
	t.Run("before contacting the quorum", func(t *testing.T) {
		state := testOwnerTLS(t, newAuthorityTestCA(t))
		state.PeerCertificates[0].NotAfter = time.Now().Add(-time.Second)
		handler := mustTestOwner(t, testOwnerConfig(),
			admissionReaderFunc(func(context.Context, string) (Admission, error) {
				t.Error("expired peer reached the quorum reader")
				return Admission{}, errors.New("unexpected read")
			}), streamObserverFunc(stableTestStream),
		)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, testOwnerRequest(t.Context(), state, body))
		if response.Code != http.StatusForbidden {
			t.Fatalf("expired established TLS peer returned %d", response.Code)
		}
	})
	t.Run("before returning a successful observation", func(t *testing.T) {
		state := testOwnerTLS(t, newAuthorityTestCA(t))
		handler := mustTestOwner(t, testOwnerConfig(), admissionReaderFunc(stableTestAdmission),
			streamObserverFunc(func(ctx context.Context, a Admission) ([]StreamObservation, error) {
				state.PeerCertificates[0].NotAfter = time.Now().Add(-time.Second)
				return stableTestStream(ctx, a)
			}),
		)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, testOwnerRequest(t.Context(), state, body))
		if response.Code != http.StatusForbidden {
			t.Fatalf("TLS peer expired during observation and returned %d", response.Code)
		}
	})
}

func TestPostgresObserverRechecksBothTLSPeers(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	now := time.Now()
	local := &x509.Certificate{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)}
	peer := postgresPeer{clientChain: []*x509.Certificate{local}}
	if !peer.validSession(*state, now) {
		t.Fatal("refused an established connection with current certificates")
	}
	if peer.validSession(*state, local.NotAfter.Add(time.Nanosecond)) {
		t.Fatal("accepted an established connection after the local client certificate expired")
	}
	peer.clientChain = nil
	if peer.validSession(*state, state.PeerCertificates[0].NotAfter.Add(time.Nanosecond)) {
		t.Fatal("accepted an established connection after the server certificate expired")
	}
}

func mutateOwnerObservation(fn func(*StreamObservation)) func(StreamObservation) ([]StreamObservation, error) {
	return func(observation StreamObservation) ([]StreamObservation, error) {
		fn(&observation)
		return []StreamObservation{observation}, nil
	}
}

func TestWALOwnerChangesDuringObservationDenyBothPhases(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	for _, phase := range []string{openPhase, confirmPhase} {
		t.Run(phase, func(t *testing.T) {
			for _, tt := range []struct {
				name   string
				change func(Admission) (Admission, error)
			}{
				{"closed", changeTestAdmission(func(a *Admission) { a.Revision++; a.Active = false })},
				{"record modified", changeTestAdmission(func(a *Admission) { a.Revision++ })},
				{"regressed revision", changeTestAdmission(func(a *Admission) { a.Revision-- })},
				{"different generation", changeTestAdmission(func(a *Admission) { a.Revision++; a.Generation++ })},
				{"equivocal credential", changeTestAdmission(func(a *Admission) { a.Standby.PeerIdentity = "different" })},
				{"quorum unavailable", func(a Admission) (Admission, error) { return a, errors.New("sensitive quorum error") }},
			} {
				t.Run(tt.name, func(t *testing.T) {
					var reads int
					handler := mustTestOwner(t, testOwnerConfig(),
						admissionReaderFunc(func(_ context.Context, _ string) (Admission, error) {
							reads++
							if reads == 1 {
								return testAdmission(), nil
							}
							return tt.change(testAdmission())
						}), streamObserverFunc(stableTestStream),
					)
					assertOwnerDenial(t, handler, testOwnerRequest(t.Context(), state, testOwnerBody(t, testOwnerPacket(phase))))
					if reads != 2 {
						t.Fatalf("quorum reads = %d; want 2", reads)
					}
				})
			}
		})
	}
}

func changeTestAdmission(fn func(*Admission)) func(Admission) (Admission, error) {
	return func(admission Admission) (Admission, error) {
		fn(&admission)
		return admission, nil
	}
}

func TestWALOwnerRequiresEligibleAdmissionBeforeObservation(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	for _, tt := range []struct {
		name   string
		change func(*Admission)
	}{
		{"zero revision", func(a *Admission) { a.Revision = 0 }},
		{"other installation", func(a *Admission) { a.InstallationID = "other" }},
		{"closed", func(a *Admission) { a.Active = false }},
		{"zero generation", func(a *Admission) { a.Generation = 0 }},
		{"changed generation", func(a *Admission) { a.Generation++ }},
		{"different channel", func(a *Admission) { a.Standby.Channel = "different" }},
		{"local standby", func(a *Admission) { a.Standby.Remote = false }},
		{"wrong application name", func(a *Admission) { a.Standby.ApplicationName = "different" }},
		{"missing standby identity", func(a *Admission) { a.Standby.PeerIdentity = "" }},
		{"missing primary identity", func(a *Admission) { a.PrimaryPeerIdentity = "" }},
		{"shared credentials", func(a *Admission) { a.Standby.PeerIdentity = a.PrimaryPeerIdentity }},
		{"serving primary differs", func(a *Admission) { a.Primary.ServerAddress = "10.1.2.4" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			handler := mustTestOwner(t, testOwnerConfig(),
				admissionReaderFunc(func(context.Context, string) (Admission, error) {
					return changeTestAdmission(tt.change)(testAdmission())
				}),
				streamObserverFunc(func(context.Context, Admission) ([]StreamObservation, error) {
					t.Error("ineligible admission reached stream observer")
					return nil, nil
				}),
			)
			assertOwnerDenial(t, handler, testOwnerRequest(t.Context(), state, testOwnerBody(t, testOwnerPacket(confirmPhase))))
		})
	}
}

func TestWALOwnerAdmissionHighWater(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	packet := testOwnerBody(t, testOwnerPacket(openPhase))
	var admission Admission
	handler := mustTestOwner(t, testOwnerConfig(),
		admissionReaderFunc(func(context.Context, string) (Admission, error) { return admission, nil }), streamObserverFunc(stableTestStream),
	)
	for _, tt := range []struct {
		name                 string
		revision, generation uint64
		closed, changed      bool
		approved             bool
	}{
		{name: "initial", revision: 89, generation: 23, approved: true},
		{name: "same grant new revision", revision: 90, generation: 23, approved: true},
		{name: "regressed revision", revision: 89, generation: 23},
		{name: "same revision equivocation", revision: 90, generation: 23, changed: true},
		{name: "previous branch now disputed", revision: 90, generation: 23},
		{name: "changed revision with disputed generation", revision: 91, generation: 23},
		{name: "new generation after equivocation", revision: 92, generation: 24, changed: true, approved: true},
		{name: "changed grant under same generation", revision: 93, generation: 24},
		{name: "known closure", revision: 94, generation: 24, closed: true},
		{name: "reopen under closed generation", revision: 95, generation: 24},
		{name: "new generation after closure", revision: 96, generation: 25, approved: true},
		{name: "new revision with old generation", revision: 97, generation: 24},
		{name: "latest generation after regression", revision: 98, generation: 25},
		{name: "new generation after regression", revision: 99, generation: 26, approved: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			admission = testAdmission()
			admission.Revision, admission.Generation, admission.Active = tt.revision, tt.generation, !tt.closed
			if tt.changed {
				admission.Standby.PeerIdentity = "other-credential"
			}
			r := testOwnerRequest(t.Context(), state, packet)
			if !tt.approved {
				assertOwnerDenial(t, handler, r)
				return
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("expected approval; got %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestWALOwnerDeniesOldAdmissionAfterConcurrentNewGrant(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	packet := testOwnerBody(t, testOwnerPacket(openPhase))
	old := testAdmission()
	newGrant := old
	newGrant.Revision++
	newGrant.Generation++
	var reads atomic.Int32
	observing, release := make(chan struct{}), make(chan struct{})
	handler := mustTestOwner(t, testOwnerConfig(),
		admissionReaderFunc(func(context.Context, string) (Admission, error) {
			switch reads.Add(1) {
			case 2, 3:
				return newGrant, nil
			default:
				return old, nil
			}
		}),
		streamObserverFunc(func(ctx context.Context, a Admission) ([]StreamObservation, error) {
			if a == old {
				close(observing)
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return stableTestStream(ctx, a)
		}),
	)
	oldResult := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, testOwnerRequest(t.Context(), state, packet))
		oldResult <- w
	}()
	select {
	case <-observing:
	case w := <-oldResult:
		t.Fatalf("old request finished before observing: %d %s", w.Code, w.Body.String())
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, testOwnerRequest(t.Context(), state, packet))
	close(release)
	if w.Code != http.StatusOK {
		t.Fatalf("new grant response = %d %s; want approval", w.Code, w.Body.String())
	}
	if oldResponse := <-oldResult; oldResponse.Code != http.StatusServiceUnavailable {
		t.Fatalf("old grant response = %d %s; want denial", oldResponse.Code, oldResponse.Body.String())
	}
	if got := reads.Load(); got != 4 {
		t.Fatalf("quorum reads = %d; want 4", got)
	}
}

func TestWALOwnerDeniesAfterDeadline(t *testing.T) {
	state := testOwnerTLS(t, newAuthorityTestCA(t))
	for _, stage := range []string{"first read", "stream observation", "final read"} {
		t.Run(stage, func(t *testing.T) {
			config := testOwnerConfig()
			config.Timeout = 100 * time.Millisecond
			var reads int
			handler := mustTestOwner(t, config,
				admissionReaderFunc(func(ctx context.Context, scope string) (Admission, error) {
					reads++
					if (stage == "first read" && reads == 1) || (stage == "final read" && reads == 2) {
						<-ctx.Done()
					}
					return stableTestAdmission(ctx, scope)
				}),
				streamObserverFunc(func(ctx context.Context, a Admission) ([]StreamObservation, error) {
					if stage == "stream observation" {
						<-ctx.Done()
					}
					return stableTestStream(ctx, a)
				}),
			)
			assertOwnerDenial(t, handler, testOwnerRequest(t.Context(), state, testOwnerBody(t, testOwnerPacket(confirmPhase))))
			want := 1
			if stage == "final read" {
				want = 2
			}
			if reads != want {
				t.Fatalf("quorum reads = %d; want %d", reads, want)
			}
		})
	}
}

func assertOwnerDenial(t *testing.T, handler http.Handler, r *http.Request) {
	t.Helper()
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || w.Body.String() != "WAL authority unavailable\n" {
		t.Fatalf("response = %d %s; want generic denial", w.Code, w.Body.String())
	}
}
