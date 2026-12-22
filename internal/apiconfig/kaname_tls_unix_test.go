//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestProtectedWorkloadRESTChecksSystemCAHostnameAndSPIFFE(t *testing.T) {
	first, next := createKanamePKI(t, 410), createKanamePKI(t, 420)
	var installed atomic.Pointer[tls.Config]
	use := func(profile *tls.Config) {
		profile.ClientAuth = tls.NoClientCert
		installed.Store(profile)
	}
	use(first.server(t, 411, kindKanameServerURI))
	var received atomic.Int64
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	peer.Config.ErrorLog = log.New(io.Discard, "", 0)
	peer.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return installed.Load(), nil }}
	peer.StartTLS()
	defer peer.Close()
	expected := kanameTLSEnrollment()
	check := func(ca string, reachable bool) {
		t.Helper()
		config, err := loadKanameRESTTLS(ca)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := ioriclient.NewWorkloadEnrollmentVerifierWithTLS(peer.URL, config, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer verifier.Close()
		before := received.Load()
		err = verifier.VerifyWorkloadEnrollment(t.Context(), expected, "encoded.header.signature")
		var want int64
		if reachable {
			want = 1
		}
		if err == nil || received.Load()-before != want {
			t.Fatalf("peer reachable %v, calls %d, error %v", reachable, received.Load()-before, err)
		}
	}
	check(first.ca, true)
	use(next.server(t, 421, kindKanameServerURI))
	check(first.ca, false)
	check(next.ca, true)
	use(next.server(t, 422, "spiffe://kaname.local/ns/prt-kaname/sa/other"))
	check(next.ca, false)
	wrongDNS := testServiceIdentity(t, next.directory, next.ca, next.key, "wrong-dns", kindKanameServerURI, x509.ExtKeyUsageServerAuth, 423, nil, "other.example")
	config, err := wrongDNS.Load()
	if err != nil {
		t.Fatal(err)
	}
	use(config)
	check(next.ca, false)
}

func TestProtectedWorkloadRESTStopsInFlightBodyAtRootCutoff(t *testing.T) {
	old, next := createKanamePKI(t, 430), createKanamePKI(t, 440)
	oldTLS, nextTLS := old.server(t, 431, kindKanameServerURI), next.server(t, 441, kindKanameServerURI)
	oldTLS.ClientAuth, nextTLS.ClientAuth = tls.NoClientCert, tls.NoClientCert
	var installed atomic.Pointer[tls.Config]
	installed.Store(oldTLS)
	var requests atomic.Int64
	var delay atomic.Bool
	started, stopped := make(chan time.Time, 1), make(chan time.Time, 1)
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if !delay.Load() {
			_, _ = io.WriteString(w, `{}`)
			return
		}
		_, _ = io.WriteString(w, `{`)
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("flush the opening response fragment: %v", err)
			return
		}
		started <- time.Now()
		<-r.Context().Done()
		stopped <- time.Now()
	}))
	peer.Config.ErrorLog = log.New(io.Discard, "", 0)
	peer.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return installed.Load(), nil }}
	peer.StartTLS()
	defer peer.Close()

	now := time.Now().UTC()
	cutoff := now.Add(2 * time.Second)
	file := kanameTLSRotation(t, old, next, now.Add(-time.Minute), cutoff)
	config, err := loadKanameRESTTLS(file)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := ioriclient.NewWorkloadEnrollmentVerifierWithTLS(peer.URL, config, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Close()
	expected := kanameTLSEnrollment()
	verify := func(ctx context.Context) error {
		return verifier.VerifyWorkloadEnrollment(ctx, expected, "encoded.header.signature")
	}
	if err := verify(t.Context()); !errors.Is(err, ioriclient.ErrNativeWorkloadEnrollmentRejected) || requests.Load() != 1 {
		t.Fatalf("retiring server did not deliver a complete response before cutoff: %v", err)
	}

	delay.Store(true)
	// Leave more time than the server's trust chain so request cancellation
	// from the caller cannot account for the observed read failure.
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- verify(ctx) }()
	select {
	case at := <-started:
		if !at.Before(cutoff) {
			t.Fatalf("response began at %v, after cutoff %v", at, cutoff)
		}
	case <-time.After(time.Until(cutoff)):
		t.Fatal("response did not begin before cutoff")
	}
	select {
	case err := <-result:
		if ioriclient.ExitCode(err) != 10 || time.Now().Before(cutoff) || ctx.Err() != nil {
			t.Fatalf("pending body did not fail as unavailable at the TLS cutoff: %v (context: %v)", err, ctx.Err())
		}
	case <-time.After(time.Until(cutoff.Add(2 * time.Second))):
		t.Fatal("the verifier kept reading after the TLS trust cutoff")
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("the verifier did not close the retiring connection")
	}

	delay.Store(false)
	if err := verify(t.Context()); err == nil || requests.Load() != 2 {
		t.Fatalf("retiring root still admitted a new request: %v (requests: %d)", err, requests.Load())
	}
	installed.Store(nextTLS)
	if err := verify(t.Context()); !errors.Is(err, ioriclient.ErrNativeWorkloadEnrollmentRejected) || requests.Load() != 3 {
		t.Fatalf("replacement root could not deliver a complete response: %v (requests: %d)", err, requests.Load())
	}
}

func kanameTLSEnrollment() ioriclient.NativeWorkloadEnrollment {
	return ioriclient.NativeWorkloadEnrollment{
		AccountID: "acc0123456789abcdefg", ApplicationID: "iap-0123456789abcdefg", ServiceAccountID: "sva0123456789abcdefg",
		ServiceAccountOperationID: "iop1123456789abcdefg", ClientID: "soc0123456789abcdefg", OperationID: "iop0123456789abcdefg",
		SubjectID: "user:usr-test", Audience: "https://vault.test", ExpiresAt: time.Now().Add(time.Hour),
	}
}

func kanameTLSRotation(t *testing.T, old, next kanameTestPKI, start, cutoff time.Time) string {
	t.Helper()
	readCA := func(file string) ([]byte, string) {
		t.Helper()
		cert, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(cert)
		if block == nil {
			t.Fatal("fixture CA has no certificate")
		}
		return cert, fmt.Sprintf("%x", sha256.Sum256(block.Bytes))
	}
	oldCA, oldPin := readCA(old.ca)
	newCA, newPin := readCA(next.ca)
	plan, err := json.Marshal(map[string]any{"from": start, "next": newPin, "previous": oldPin, "until": cutoff})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("IORI_SYSTEM_CA_ROTATION", string(plan))
	return writeFile(t, old.directory, "overlap.crt", bytes.Join([][]byte{oldCA, newCA}, nil), 0644)
}

func TestProtectedAPIKanameClientDeadlineFollowsRootCutoff(t *testing.T) {
	old, next := createKanamePKI(t, 10), createKanamePKI(t, 20)
	start := time.Now().UTC().Truncate(time.Second)
	cutoff := start.Add(5 * time.Minute)
	file := kanameTLSRotation(t, old, next, start, cutoff)
	old.identity.CAFile, next.identity.CAFile = file, file
	if _, deadline, err := loadSystemKanameTLS(old.identity, kindKanameAPIEdgeURI, start); err != nil || !deadline.Equal(cutoff) {
		t.Fatalf("retiring client deadline %v, error %v, want %v", deadline, err, cutoff)
	}
	if _, _, err := loadSystemKanameTLS(old.identity, kindKanameAPIEdgeURI, cutoff); err == nil {
		t.Fatal("the retiring client kept its authority at the exact cutoff")
	}
	if _, deadline, err := loadSystemKanameTLS(next.identity, kindKanameAPIEdgeURI, cutoff); err != nil || !deadline.After(cutoff) {
		t.Fatalf("replacement client did not keep its own lifetime: %v, %v", deadline, err)
	}
}

func TestProtectedAPIKanameRotatesPooledAuthorityAndActorCapability(t *testing.T) {
	first, next := createKanamePKI(t, 100), createKanamePKI(t, 200)
	wrongPeer := next.server(t, 201, "spiffe://kaname.local/ns/prt-kaname/sa/other")
	var leakedClientIdentity atomic.Bool
	wrongPeer.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) > 0 {
			leakedClientIdentity.Store(true)
		}
		return nil
	}
	projection := kanameTLSProjection(t)
	projection.publish(first, 1, false)
	var installed atomic.Pointer[tls.Config]
	installed.Store(first.server(t, 101, kindKanameServerURI))
	const issuer, audience, clientID = "https://issuer.test", "https://api.test", "oic-fixture"
	bearer := kanameTLSJWT(t, issuer, audience, clientID)
	var handshakes, calls, iamCertificate, authCertificate atomic.Int64
	peer := &kanameTLSIAM{}
	rpc := grpc.NewServer()
	iamv1.RegisterInternalIAMServiceServer(rpc, peer)
	iamv1.RegisterInternalSessionRevocationsServiceServer(rpc, peer)
	t.Cleanup(rpc.Stop)
	httpPeer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		serial := r.TLS.PeerCertificates[0].SerialNumber.Int64()
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			iamCertificate.Store(serial)
			rpc.ServeHTTP(w, r)
			return
		}
		if r.ProtoMajor != 2 {
			t.Error("protected token introspection lost HTTP/2")
		}
		authCertificate.Store(serial)
		_, _ = fmt.Fprintf(w, `{"active":%t}`, r.URL.Path == "/internal/tokens/introspect" && r.FormValue("token") == bearer)
	}))
	httpPeer.EnableHTTP2 = true
	httpPeer.Config.ErrorLog = log.New(io.Discard, "", 0)
	httpPeer.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		return installed.Load(), nil
	}}
	httpPeer.StartTLS()
	t.Cleanup(httpPeer.Close)

	profile := KanameAdmission{
		IntrospectionURL: httpPeer.URL + "/internal/tokens/introspect", IAMAddress: httpPeer.Listener.Addr().String(),
		Audience: audience, PortalClientID: clientID, TLS: projection.files, Timeout: Duration(2 * time.Second),
		SessionRevocation: &KanameSessionRevocation{Address: httpPeer.Listener.Addr().String(), TLS: projection.files},
	}
	config := Config{Runtime: RuntimeConfig{KanameIssuer: issuer, Victoria: &victoriaConfig{MetricsProxy: &metricsProxyEndpoint{}}}}
	loaded, err := config.loadKanameAdmission(profile)
	if err != nil || loaded.ReadTLS == nil {
		t.Fatalf("protected profile lost its material source: %v", err)
	}
	authority, err := access.NewDirectKaname(loaded)
	if err != nil {
		t.Fatal(err)
	}
	defer authority.Close()
	check := func(actor access.Actor, want error) {
		t.Helper()
		allowed, err := authority.Check(t.Context(), actor, "iori_environment:env-1", "v_readrevisionstatus")
		if !errors.Is(err, want) || allowed != (want == nil) {
			t.Fatalf("permission allowed %v, got error %v, want %v", allowed, err, want)
		}
	}
	authenticate := func(want error) access.Actor {
		t.Helper()
		actor, err := authority.Authenticate(t.Context(), bearer)
		if !errors.Is(err, want) {
			t.Fatalf("authentication error %v, want %v", err, want)
		}
		return actor
	}
	actor := authenticate(nil)
	check(actor, nil)
	pooled := handshakes.Load()
	check(actor, nil)
	if pooled != handshakes.Load() || authCertificate.Load() != 100 || iamCertificate.Load() != 100 {
		t.Fatal("test did not reuse the mTLS authority connections")
	}
	forged := actor
	forged.SubjectID = "user:other-account"
	check(forged, access.ErrUnauthenticated)

	projection.publish(next, 2, false)
	before := calls.Load()
	check(actor, access.ErrUnavailable)
	authenticate(access.ErrUnavailable)
	if calls.Load() != before {
		t.Fatal("stale authority connections accepted a request after the client changed CA")
	}
	installed.Store(wrongPeer)
	authenticate(access.ErrUnavailable)
	if calls.Load() != before || leakedClientIdentity.Load() {
		t.Fatal("the wrong Kaname SPIFFE identity received a credential or client certificate")
	}
	installed.Store(next.server(t, 202, kindKanameServerURI))
	replacement := authenticate(nil)
	check(replacement, nil)
	check(actor, access.ErrUnavailable)
	if authCertificate.Load() != 200 || iamCertificate.Load() != 200 {
		t.Fatal("the renewed leaf did not reach both Kaname transports")
	}
	projection.publish(next, 3, true)
	before = calls.Load()
	authenticate(access.ErrUnavailable)
	check(replacement, access.ErrUnavailable)
	if calls.Load() != before {
		t.Fatal("invalid projected credentials were used on a pooled connection")
	}
	projection.publish(next, 4, false)
	recovered := authenticate(nil)
	check(recovered, nil)
	used := false
	if err := authority.WithOriginalCredential(t.Context(), recovered, sha256.Sum256([]byte(bearer)), func(context.Context) error {
		projection.publish(next, 5, true)
		return nil
	}, func(context.Context, []byte) error {
		used = true
		return nil
	}); !errors.Is(err, access.ErrUnavailable) || used {
		t.Fatalf("bearer handoff ran after the bound authority was invalidated: %v", err)
	}
	projection.publish(next, 6, false)
	recovered = authenticate(nil)
	peer.revoked.Store(true)
	check(recovered, access.ErrUnauthenticated)
}

func TestProtectedRevocationEndpointIsStillKaname(t *testing.T) {
	pki := createKanamePKI(t, 361)
	other := createKanamePKI(t, 362)
	profile := KanameAdmission{
		TLS:               pki.identity,
		SessionRevocation: &KanameSessionRevocation{Address: "revocation.example:443", TLS: other.identity},
	}
	if _, err := profile.loadRuntime("https://issuer.test", true, nil); !errors.Is(err, errKanameTLS) {
		t.Fatalf("separate revocation channel accepted a different system CA: %v", err)
	}
	profile.SessionRevocation.TLS = pki.identity
	config, err := profile.loadRuntime("https://issuer.test", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if config.RevocationAddress != profile.SessionRevocation.Address {
		t.Fatal("lost the dedicated endpoint for checking revocation")
	}
	check := config.RevocationTLSConfig.VerifyConnection
	for i, uri := range []string{kindKanameServerURI, "spiffe://kaname.local/ns/prt-iori/sa/other"} {
		server := pki.server(t, 363+int64(i), uri)
		state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{server.Certificates[0].Leaf}}
		if err := check(state); (err == nil) != (uri == kindKanameServerURI) {
			t.Fatalf("unexpected revocation peer check for %q: %v", uri, err)
		}
	}
}

func TestProtectedAPIKanameRequiresClientCertificateOnEveryChannel(t *testing.T) {
	const issuer, audience, clientID = "https://issuer.test", "https://api.test", "oic-fixture"
	for _, omitted := range []string{"introspection", "iam", "revocation"} {
		t.Run(omitted, func(t *testing.T) {
			pki := createKanamePKI(t, 300)
			serverTLS := pki.server(t, 301, kindKanameServerURI)
			peer := &kanameTLSIAM{}
			rpc := grpc.NewServer()
			iamv1.RegisterInternalIAMServiceServer(rpc, peer)
			iamv1.RegisterInternalSessionRevocationsServiceServer(rpc, peer)
			t.Cleanup(rpc.Stop)
			var unverifiedRequests atomic.Int64
			start := func(lane string, handler http.Handler) *httptest.Server {
				config := serverTLS.Clone()
				if lane == omitted {
					config.ClientAuth = tls.NoClientCert
					handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						unverifiedRequests.Add(1)
						w.WriteHeader(http.StatusForbidden)
					})
				}
				server := httptest.NewUnstartedServer(handler)
				server.EnableHTTP2 = true
				server.Config.ErrorLog = log.New(io.Discard, "", 0)
				server.TLS = config
				server.StartTLS()
				t.Cleanup(server.Close)
				return server
			}
			introspection := start("introspection", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"active":true}`))
			}))
			iam := start("iam", rpc)
			revocation := start("revocation", rpc)
			profile := KanameAdmission{
				IntrospectionURL: introspection.URL + "/internal/tokens/introspect", IAMAddress: iam.Listener.Addr().String(),
				Audience: audience, PortalClientID: clientID, TLS: pki.identity, Timeout: Duration(2 * time.Second),
				SessionRevocation: &KanameSessionRevocation{Address: revocation.Listener.Addr().String(), TLS: pki.identity},
			}
			config, err := profile.loadRuntime(issuer, true, nil)
			if err != nil {
				t.Fatal(err)
			}
			client, err := access.NewKaname(config)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			actor, err := client.Authenticate(t.Context(), kanameTLSJWT(t, issuer, audience, clientID))
			if omitted == "iam" {
				if err != nil {
					t.Fatal(err)
				}
				var allowed bool
				allowed, err = client.Check(t.Context(), actor, "iori_environment:env-1", "v_readrevisionstatus")
				if allowed {
					t.Fatal("IAM admitted a request without mutual TLS")
				}
			}
			if !errors.Is(err, access.ErrUnavailable) || unverifiedRequests.Load() != 0 {
				t.Fatalf("one-way TLS reached the %s service, calls %d, error %v", omitted, unverifiedRequests.Load(), err)
			}
		})
	}
}

type kanameTLSIAM struct {
	iamv1.UnimplementedInternalIAMServiceServer
	iamv1.UnimplementedInternalSessionRevocationsServiceServer
	revoked atomic.Bool
}

func (k *kanameTLSIAM) IsRevoked(context.Context, *iamv1.IsRevokedRequest) (*iamv1.IsRevokedResponse, error) {
	return &iamv1.IsRevokedResponse{Revoked: k.revoked.Load()}, nil
}

func (*kanameTLSIAM) Check(_ context.Context, request *iamv1.CheckRequest) (*iamv1.CheckResponse, error) {
	return &iamv1.CheckResponse{Allowed: request.GetSubjectId() == "user:usr-fixture" && request.GetObject() == "iori_environment:env-1" &&
		request.GetRelation() == "v_readrevisionstatus" && request.GetConsistency() == iamv1.CheckRequest_HIGHER_CONSISTENCY}, nil
}

type kanameTestPKI struct {
	ca, key, directory string
	identity           MTLS
}

func createKanamePKI(t *testing.T, serial int64) kanameTestPKI {
	t.Helper()
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	return kanameTestPKI{ca: ca, key: key, directory: dir, identity: testServiceIdentity(t, dir, ca, key, "api", kindKanameAPIEdgeURI, x509.ExtKeyUsageClientAuth, serial, nil)}
}

func (p kanameTestPKI) server(t *testing.T, serial int64, uri string) *tls.Config {
	t.Helper()
	files := effectTestCertificate(t, p.directory, p.ca, p.key, fmt.Sprintf("server-%d", serial), uri, x509.ExtKeyUsageServerAuth, serial)
	material, err := files.Load()
	if err != nil {
		t.Fatal(err)
	}
	material.ClientAuth = tls.RequireAndVerifyClientCert
	material.ClientCAs, material.RootCAs = material.RootCAs, nil
	material.NextProtos = []string{"h2", "http/1.1"}
	return material
}

type kanameTLSProjectionFixture struct {
	t     *testing.T
	dir   string
	files MTLS
}

func kanameTLSProjection(t *testing.T) kanameTLSProjectionFixture {
	t.Helper()
	dir := protectedFixtureDir(t)
	paths := make([]string, 0, 3)
	for _, name := range []string{"ca.crt", "api.crt", "api.key"} {
		path := filepath.Join(dir, name)
		link(t, "..data/"+name, path)
		paths = append(paths, path)
	}
	return kanameTLSProjectionFixture{t: t, dir: dir, files: MTLS{CAFile: paths[0], CertificateFile: paths[1], KeyFile: paths[2]}}
}

func (f kanameTLSProjectionFixture) publish(p kanameTestPKI, seq int, invalid bool) {
	f.t.Helper()
	generation := fmt.Sprintf("..2026_12_21_04_05_06.%d", seq)
	dir := filepath.Join(f.dir, generation)
	if err := os.Mkdir(dir, 0755); err != nil {
		f.t.Fatal(err)
	}
	for _, file := range []struct {
		name, source string
		mode         os.FileMode
	}{{"ca.crt", p.ca, 0644}, {"api.crt", p.identity.CertificateFile, 0644}, {"api.key", p.identity.KeyFile, 0600}} {
		raw, err := os.ReadFile(file.source)
		if err != nil {
			f.t.Fatal(err)
		}
		if invalid && file.name == "api.key" {
			raw = []byte("invalid")
		}
		writeFile(f.t, dir, file.name, raw, file.mode)
	}
	next := filepath.Join(f.dir, "..data_next")
	link(f.t, generation, next)
	if err := os.Rename(next, filepath.Join(f.dir, "..data")); err != nil {
		f.t.Fatal(err)
	}
}

func kanameTLSJWT(t *testing.T, issuer, audience, client string) string {
	t.Helper()
	claims, err := json.Marshal(map[string]any{"iss": issuer, "aud": audience, "client_id": client, "sub": "usr-fixture",
		"kaname_principal_id": "usr-fixture", "kaname_principal_type": "user", "jti": "session", "acr": "2",
		"exp": time.Now().Add(time.Hour).Unix(), "auth_time": time.Now().Add(-time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	digest := sha256.Sum256(claims)
	return encode([]byte(`{"alg":"EdDSA","typ":"at+jwt","kid":"fixture"}`)) + "." + encode(claims) + "." + encode(digest[:])
}
