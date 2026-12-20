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
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	testInstallation = "iori-prod"
	testPeer         = "spiffe://infra.example/postgres/wal-authority"
	testChannel      = "remote-eu-west-stream"
)

func TestWALClientPinsServingKey(t *testing.T) {
	ca := newAuthorityTestCA(t)
	cfg := testConfig(t, ca)
	server := startTestServer(t, ca, ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", testPeer),
		tls.RequireAndVerifyClientCert, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	cfg.Origin = server.URL
	cfg.PeerSPKISHA256 = sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.transport.PostNoContent(t.Context(), []byte(`{}`)); err != nil {
		t.Fatalf("WAL client rejected the enrolled serving key: %v", err)
	}
	cfg.PeerSPKISHA256[0] ^= 1
	client, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.transport.PostNoContent(t.Context(), []byte(`{}`)); !errors.Is(err, ownerhttp.ErrUnavailable) {
		t.Fatalf("WAL client accepted a different serving key: %v", err)
	}
}

func testPrimary() store.Primary {
	return store.Primary{
		NodeName: "primary-eu-east", SystemIdentifier: "17883400170142569411",
		Timeline: "0000000A", ServerAddress: "10.1.2.3",
		SynchronousStandbyNames: `FIRST 1 ("remote-west")`, FSYNC: true, FullPageWrites: true,
	}
}

func TestWALAuthorityCurrentApprovalAndBoundary(t *testing.T) {
	primary := testPrimary()
	var calls atomic.Int32
	requestIDs := make(chan string, 4)
	client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
		packet := testRequest(t, req)
		requestIDs <- packet.RequestID
		if packet.Primary != wirePrimary(primary) {
			t.Errorf("unexpected primary: %+v", packet.Primary)
		}
		switch calls.Add(1) {
		case 1:
			if packet.Phase != "open" || packet.Generation != "" || packet.StandbyChannel != "" || packet.InsertLSN != "" {
				t.Errorf("unexpected Open request: %+v", packet)
			}
		case 2:
			if packet.Phase != "confirm" || packet.Generation != "23" ||
				packet.StandbyChannel != testChannel || packet.InsertLSN != "A/FFFFFFF0" {
				t.Errorf("unexpected Confirm request: %+v", packet)
			}
		default:
			t.Error("unexpected round trip")
		}
		writeReply(t, w, testReply(packet))
	})
	approval, err := client.Open(t.Context(), primary)
	if err != nil || approval != (store.WALApproval{Generation: 23, Primary: primary, Standby: testChannel}) {
		t.Fatalf("Open returned %+v, %v", approval, err)
	}
	if err := client.Confirm(t.Context(), approval, store.WALBoundary{Primary: primary, InsertLSN: "A/FFFFFFF0"}); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if first, second := <-requestIDs, <-requestIDs; first == "" || first == second {
		t.Fatal("requests must have different nonces")
	}
}

func TestWALAuthorityReservesReportAndProbeTransports(t *testing.T) {
	const ordinaryLimit = 8
	var opened atomic.Int32
	arrived := make(chan struct{}, ordinaryLimit)
	release := make(chan struct{})
	probesArrived := make(chan struct{}, 2)
	releaseProbes := make(chan struct{})
	client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
		packet := testRequest(t, req)
		if packet.Phase == confirmPhase {
			probesArrived <- struct{}{}
			select {
			case <-releaseProbes:
			case <-req.Context().Done():
				return
			}
		} else if opened.Add(1) <= ordinaryLimit {
			arrived <- struct{}{}
			select {
			case <-release:
			case <-req.Context().Done():
				return
			}
		}
		writeReply(t, w, testReply(packet))
	})
	primary := testPrimary()
	results := make(chan error, ordinaryLimit)
	for range ordinaryLimit {
		go func() {
			_, err := client.Open(t.Context(), primary)
			results <- err
		}()
	}
	defer func() {
		close(release)
		for range ordinaryLimit {
			if err := <-results; err != nil {
				t.Errorf("ordinary Open: %v", err)
			}
		}
	}()

	wait, cancelWait := context.WithTimeout(t.Context(), time.Second)
	defer cancelWait()
	for range ordinaryLimit {
		select {
		case <-arrived:
		case <-wait.Done():
			t.Fatal("ordinary requests did not occupy all eight WAL connections")
		}
	}
	heavy, cancelHeavy := context.WithTimeout(store.WithHeavyQuery(t.Context()), 100*time.Millisecond)
	defer cancelHeavy()
	if _, err := client.Open(heavy, primary); !errors.Is(err, errUnavailable) || opened.Load() != ordinaryLimit {
		t.Fatalf("heavy request should share the occupied general transport: %v, %d requests entered", err, opened.Load())
	}
	report, cancelReport := context.WithTimeout(store.WithControllerReport(t.Context()), 750*time.Millisecond)
	defer cancelReport()
	approval, err := client.Open(report, primary)
	if err != nil || approval.Generation != 23 {
		t.Fatalf("report Open while ordinary connections were busy: %+v, %v", approval, err)
	}

	probe, cancelProbes := context.WithTimeout(store.WithReadinessProbe(t.Context()), 750*time.Millisecond)
	defer cancelProbes()
	boundary := store.WALBoundary{Primary: primary, InsertLSN: "A/FFFFFFF0"}
	probeResults := make(chan error, 2)
	for range 2 {
		go func() { probeResults <- client.Confirm(probe, approval, boundary) }()
	}
	for range 2 {
		select {
		case <-probesArrived:
		case <-probe.Done():
			t.Fatal("both probe requests must reach the authority while ordinary connections are busy")
		}
	}
	close(releaseProbes)
	for range 2 {
		if err := <-probeResults; err != nil {
			t.Fatalf("probe Confirm while ordinary connections were busy: %v", err)
		}
	}
}

func TestWALAuthorityRejectsInvalidOpen(t *testing.T) {
	t.Run("local sample rejected before transport", func(t *testing.T) {
		client := testClient(t, func(http.ResponseWriter, *http.Request) {
			t.Error("local eligibility failure sent a request to the WAL owner")
		})
		primary := testPrimary()
		primary.SynchronousStandbyNames = ""
		if _, err := client.Open(t.Context(), primary); !errors.Is(err, store.ErrWALSampleIneligible) {
			t.Fatalf("invalid local eligibility error: %v", err)
		}
	})
	tests := []struct {
		name   string
		change func(*wireResponse)
	}{
		{"wrong installation", func(r *wireResponse) { r.InstallationID = "elsewhere" }},
		{"wrong phase", func(r *wireResponse) { r.Phase = "confirm" }},
		{"replayed nonce", func(r *wireResponse) { r.RequestID = "earlier" }},
		{"stale observation", func(r *wireResponse) { r.ObservedAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano) }},
		{"future observation", func(r *wireResponse) { r.ObservedAt = time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano) }},
		{"unknown generation", func(r *wireResponse) { r.Approval.Generation = "0" }},
		{"malformed generation", func(r *wireResponse) { r.Approval.Generation = "023" }},
		{"changed node", func(r *wireResponse) { r.Approval.Primary.NodeName = "other" }},
		{"changed system", func(r *wireResponse) { r.Approval.Primary.SystemIdentifier = "121212121" }},
		{"changed address", func(r *wireResponse) { r.Approval.Primary.ServerAddress = "10.1.2.4" }},
		{"changed timeline", func(r *wireResponse) { r.Approval.Primary.Timeline = "0000000B" }},
		{"recovery", func(r *wireResponse) { r.Approval.Primary.Recovery = true }},
		{"fsync disabled", func(r *wireResponse) { r.Approval.Primary.FSYNC = false }},
		{"full page writes disabled", func(r *wireResponse) { r.Approval.Primary.FullPageWrites = false }},
		{"local standby", func(r *wireResponse) { r.Approval.Standby.Remote = false }},
		{"wrong standby", func(r *wireResponse) { r.Approval.Standby.ApplicationName = "remote-other" }},
		{"missing channel", func(r *wireResponse) { r.Approval.Standby.Channel = "" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
				reply := testReply(testRequest(t, req))
				tt.change(&reply)
				writeReply(t, w, reply)
			})
			if approval, err := client.Open(t.Context(), testPrimary()); err == nil || approval != (store.WALApproval{}) {
				t.Fatalf("Open returned %+v, %v", approval, err)
			}
		})
	}
}

func TestWALAuthorityRejectsInvalidConfirm(t *testing.T) {
	tests := []struct {
		name   string
		change func(*wireResponse)
	}{
		{"missing flush", func(r *wireResponse) { r.Flush = nil }},
		{"local standby", func(r *wireResponse) { r.Approval.Standby.Remote = false }},
		{"old generation", func(r *wireResponse) { r.Approval.Generation = "22" }},
		{"new generation", func(r *wireResponse) { r.Approval.Generation = "24" }},
		{"new primary", func(r *wireResponse) { r.Approval.Primary.NodeName = "other" }},
		{"new approved channel", func(r *wireResponse) { r.Approval.Standby.Channel = "other" }},
		{"other flush channel", func(r *wireResponse) { r.Flush.Channel = "other" }},
		{"other flush line", func(r *wireResponse) { r.Flush.Timeline = "0000000B" }},
		{"other flush system", func(r *wireResponse) { r.Flush.SystemIdentifier = "121212121" }},
		{"unauthenticated flush", func(r *wireResponse) { r.Flush.Authenticated = false }},
		{"missing flush LSN", func(r *wireResponse) { r.Flush.FlushLSN = "" }},
		{"malformed flush LSN", func(r *wireResponse) { r.Flush.FlushLSN = "C/100000000" }},
		{"short flush LSN", func(r *wireResponse) { r.Flush.FlushLSN = "A/FFFFFFEF" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
				packet := testRequest(t, req)
				reply := testReply(packet)
				if packet.Phase == "confirm" {
					tt.change(&reply)
				}
				writeReply(t, w, reply)
			})
			primary := testPrimary()
			approval, err := client.Open(t.Context(), primary)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Confirm(t.Context(), approval, store.WALBoundary{Primary: primary, InsertLSN: "A/FFFFFFF0"}); err == nil {
				t.Fatal("accepted invalid Confirm")
			}
		})
	}
}

func TestWALAuthorityRejectsAmbiguousOrUnboundedReply(t *testing.T) {
	tests := []struct {
		name   string
		change func(string) string
	}{
		{"duplicated field", func(body string) string {
			return strings.Replace(body, `"version":1`, `"version":1,"version":1`, 1)
		}},
		{"missing boolean", func(body string) string {
			return strings.Replace(body, `"recovery":false,`, "", 1)
		}},
		{"case alias", func(body string) string {
			return strings.Replace(body, `"systemIdentifier"`, `"SystemIdentifier"`, 1)
		}},
		{"null boolean", func(body string) string {
			return strings.Replace(body, `"recovery":false`, `"recovery":null`, 1)
		}},
		{"trailing data", func(body string) string { return body + `{}` }},
		{"oversize", func(body string) string { return body + strings.Repeat(" ", maxResponseBytes) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
				result := testReply(testRequest(t, req))
				raw, err := json.Marshal(result)
				if err != nil {
					t.Errorf("fixture encoding: %v", err)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tt.change(string(raw)))
			})
			if _, err := client.Open(t.Context(), testPrimary()); err == nil {
				t.Fatal("accepted ambiguous reply")
			}
		})
	}
}

func TestWALAuthoritySupersedesAnInflightOlderGeneration(t *testing.T) {
	var calls atomic.Int32
	first := make(chan struct{})
	release := make(chan struct{})
	client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
		packet := testRequest(t, req)
		generation := "24"
		if calls.Add(1) == 1 {
			generation = "23"
			close(first)
			select {
			case <-release:
			case <-req.Context().Done():
				return
			}
		}
		reply := testReply(packet)
		reply.Approval.Generation = generation
		writeReply(t, w, reply)
	})
	primary := testPrimary()
	firstResult := make(chan error, 1)
	go func() {
		_, err := client.Open(t.Context(), primary)
		firstResult <- err
	}()
	select {
	case <-first:
	case <-time.After(defaultTimeout):
		t.Fatal("first request did not reach the authority")
	}
	approval, err := client.Open(store.WithControllerReport(t.Context()), primary)
	close(release)
	if err != nil || approval.Generation != 24 {
		t.Fatalf("new generation did not open: %+v, %v", approval, err)
	}
	if err := <-firstResult; !errors.Is(err, errApprovalChanged) {
		t.Fatalf("older generation after observing a replacement in the report lane: %v", err)
	}
}

func TestWALAuthorityRejectsEquivocalGeneration(t *testing.T) {
	var calls atomic.Int32
	client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
		reply := testReply(testRequest(t, req))
		switch calls.Add(1) {
		case 2:
			reply.Approval.Standby.Channel = "second-channel"
		case 4:
			reply.Approval.Generation = "24"
		}
		writeReply(t, w, reply)
	})
	primary := testPrimary()
	if _, err := client.Open(t.Context(), primary); err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []struct {
		name string
		ctx  context.Context
	}{
		{"equivocation", store.WithControllerReport(t.Context())},
		{"previous approval after equivocation", store.WithReadinessProbe(t.Context())},
	} {
		if _, err := client.Open(attempt.ctx, primary); !errors.Is(err, errApprovalChanged) {
			t.Fatalf("expected changed approval for %s: %v", attempt.name, err)
		}
	}
	if approval, err := client.Open(t.Context(), primary); err != nil || approval.Generation != 24 {
		t.Fatalf("superseding approval returned %+v, %v", approval, err)
	}
}

func TestWALAuthorityUsesLiveEvidenceAfterOpen(t *testing.T) {
	var calls atomic.Int32
	client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
		packet := testRequest(t, req)
		if calls.Add(1) != 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		writeReply(t, w, testReply(packet))
	})
	primary := testPrimary()
	approval, err := client.Open(t.Context(), primary)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Confirm(t.Context(), approval, store.WALBoundary{Primary: primary, InsertLSN: "B/1"}); err == nil {
		t.Fatal("used Open evidence after the authority became unavailable")
	}
	if _, err := client.Open(t.Context(), primary); err == nil {
		t.Fatal("opened from a prior live approval")
	}
}

func TestWALAuthorityRejectsExpiredRoundTrip(t *testing.T) {
	started := make(chan struct{})
	client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
		packet := testRequest(t, req)
		close(started)
		<-req.Context().Done()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(testReply(packet))
	})
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if _, err := client.Open(ctx, testPrimary()); err == nil {
		t.Fatal("accepted a response after the caller deadline")
	}
	select {
	case <-started:
	default:
		t.Fatal("request did not reach the authority")
	}
}

func TestWALAuthorityMutualTLSAndPeerPin(t *testing.T) {
	ca := newAuthorityTestCA(t)
	otherCA := newAuthorityTestCA(t)
	tests := []struct {
		name       string
		issuer     authorityTestCA
		ip         string
		uris       []string
		clientAuth tls.ClientAuthType
	}{
		{"different SPIFFE identity", ca, "127.0.0.1", []string{testPeer + "-other"}, tls.RequireAndVerifyClientCert},
		{"noncanonical URI SAN", ca, "127.0.0.1", []string{testPeer + "#"}, tls.RequireAndVerifyClientCert},
		{"ambiguous URI SAN", ca, "127.0.0.1", []string{testPeer, testPeer + "-other"}, tls.RequireAndVerifyClientCert},
		{"wrong hostname", ca, "127.0.0.2", []string{testPeer}, tls.RequireAndVerifyClientCert},
		{"untrusted issuer", otherCA, "127.0.0.1", []string{testPeer}, tls.RequireAndVerifyClientCert},
		{"one-way TLS", ca, "127.0.0.1", []string{testPeer}, tls.NoClientCert},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(t, ca)
			server := startTestServer(t, ca, tt.issuer.issue(t, x509.ExtKeyUsageServerAuth, tt.ip, tt.uris...), tt.clientAuth,
				func(w http.ResponseWriter, req *http.Request) {
					t.Error("sent an authority request over an unauthenticated channel")
					writeReply(t, w, testReply(testRequest(t, req)))
				})
			cfg.Origin = server.URL
			client, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client.Open(t.Context(), testPrimary()); err == nil {
				t.Fatal("accepted an unauthenticated channel")
			}
		})
	}
}

func TestWALAuthorityDoesNotFollowRedirect(t *testing.T) {
	var redirected atomic.Int32
	client := testClient(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/elsewhere" {
			redirected.Add(1)
			return
		}
		http.Redirect(w, req, "/elsewhere", http.StatusTemporaryRedirect)
	})
	if _, err := client.Open(t.Context(), testPrimary()); err == nil || redirected.Load() != 0 {
		t.Fatalf("redirect handling: error %v, redirects followed %d", err, redirected.Load())
	}
}

func TestWALAuthorityRequiresExactlyOneConfiguredStandby(t *testing.T) {
	cases := map[string]string{
		"remote_west":                      "remote_west",
		"012":                              "012",
		`"remote-west"`:                    "remote-west",
		"1 (remote_west)":                  "remote_west",
		"any 1 (remote_west)":              "remote_west",
		`FIRST 1 ("remote west, primary")`: "remote west, primary",
		`ANY 01 ("remote""quoted")`:        "remote\"quoted",
		"":                                 "",
		"*":                                "",
		`"*"`:                              "",
		"remote_west, remote_east":         "",
		"ANY 1 (remote_west, remote_east)": "",
		"FIRST 2 (remote_west)":            "",
		"FIRST 1 (remote_west) extra":      "",
	}
	for input, want := range cases {
		if actual := singleStandbyName(input); actual != want {
			t.Errorf("singleStandbyName(%q) = %q, want %q", input, actual, want)
		}
	}
}

func testRequest(t *testing.T, req *http.Request) wireRequest {
	t.Helper()
	if req.Method != http.MethodPost || req.URL.String() != "/v1/wal/verify" ||
		req.Header.Get("Content-Type") != "application/json" ||
		req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || req.TLS.DidResume {
		t.Errorf("unexpected request route or transport: %s %s", req.Method, req.URL)
	}
	var packet wireRequest
	if err := json.NewDecoder(req.Body).Decode(&packet); err != nil {
		t.Errorf("decode request: %v", err)
	}
	if packet.Version != 1 || packet.InstallationID != testInstallation || packet.RequestID == "" {
		t.Errorf("unexpected request scope: %+v", packet)
	}
	return packet
}

func testReply(packet wireRequest) wireResponse {
	result := wireResponse{
		Version: 1, RequestID: packet.RequestID, InstallationID: packet.InstallationID,
		Phase: packet.Phase, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Approval: wireApproval{
			Generation: "23", Primary: wirePrimary(testPrimary()),
			Standby: wireStandby{ApplicationName: "remote-west", Channel: testChannel, Remote: true},
		},
	}
	if packet.Phase == "confirm" {
		result.Flush = &wireFlush{
			Channel: testChannel, SystemIdentifier: packet.Primary.SystemIdentifier,
			Timeline: packet.Primary.Timeline, FlushLSN: "B/10", Authenticated: true,
		}
	}
	return result
}

func writeReply(t *testing.T, w http.ResponseWriter, result wireResponse) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		t.Errorf("encode fixture reply: %v", err)
	}
}

func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	return testClientForProfile(t, "", handler)
}

func testClientForProfile(t *testing.T, profile Profile, handler http.HandlerFunc) *Client {
	t.Helper()
	ca := newAuthorityTestCA(t)
	cfg := testConfig(t, ca)
	cfg.Profile = profile
	server := startTestServer(t, ca, ca.issue(t, x509.ExtKeyUsageServerAuth, "127.0.0.1", testPeer),
		tls.RequireAndVerifyClientCert, handler)
	cfg.Origin = server.URL
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func testConfig(t *testing.T, ca authorityTestCA) Config {
	t.Helper()
	return Config{
		InstallationID: testInstallation, PeerURI: testPeer, RootCAs: ca.roots,
		ClientCertificate: ca.issue(t, x509.ExtKeyUsageClientAuth, "", "spiffe://infra.example/iori"),
	}
}

type authorityTestCA struct {
	cert  *x509.Certificate
	key   ed25519.PrivateKey
	roots *x509.CertPool
}

func newAuthorityTestCA(t *testing.T) authorityTestCA {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return authorityTestCA{cert: cert, key: private, roots: pool}
}

func (ca authorityTestCA) issue(t *testing.T, usage x509.ExtKeyUsage, ip string, peer ...string) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	for _, uri := range peer {
		template.URIs = append(template.URIs, &url.URL{Scheme: "spiffe", Opaque: strings.TrimPrefix(uri, "spiffe:")})
	}
	if ip != "" {
		template.IPAddresses = []net.IP{net.ParseIP(ip)}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: private}
}

func startTestServer(t *testing.T, clientCA authorityTestCA, certificate tls.Certificate,
	clientAuth tls.ClientAuthType, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate},
		ClientAuth: clientAuth, ClientCAs: clientCA.roots,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
