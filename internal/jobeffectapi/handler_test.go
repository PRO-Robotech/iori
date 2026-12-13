// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
)

const testPeer = "spiffe://iori.test/controllers/controller-7"

var (
	testDigest = "sha256:" + strings.Repeat("1", 64)
	testPair   = jobledger.Pair{Generation: 7, Revision: 11, TargetsDigest: testDigest}
	testScope  = jobledger.Scope{InstallationID: "installed", OwnerID: "owner", TargetID: "job-target",
		Address: store.Address{AccountID: "account-1", ProjectID: "project", ApplicationID: "api", EnvironmentID: "dev"}}
	testKey      = jobledger.Key{InstallationID: testScope.InstallationID, Address: testScope.Address, ComponentID: "once", RunKey: "run_42"}
	testTime     = time.Date(2026, 12, 5, 7, 8, 9, 30_000_000, time.UTC)
	testTimeJSON = `"2026-12-05T07:08:09.030000000Z"`
	testEvidence = "fence-" + strings.Repeat("a", 64)
	testProof    = fenceproof.Proof{Target: store.FenceTarget{Kind: "jobs", TargetID: testScope.TargetID},
		Mechanism: "fenced_at_owner", EvidenceRef: testEvidence, Attestation: "signed.payload.signature"}
)

func TestOwnerControlRoutesExactScopeAndProjectsResults(t *testing.T) {
	cfg := testConfig(t)
	owner := &fakeOwner{}
	handler := newHandler(t, cfg, owner)
	peer := testTLS(t, testPeer)
	keyFields := `,"componentId":"once","runKey":"run_42"`
	proof := `{"target":{"kind":"jobs","targetId":"job-target"},"mechanism":"fenced_at_owner","evidenceRef":"` +
		testEvidence + `","attestation":"signed.payload.signature"}`
	cases := []struct {
		action string
		fields string
		reply  string
	}{
		{"close", "", `"gate":{"pair":` + pairJSON() + `,"open":false}`},
		{"pending", "", `"pending":[{"componentId":"once","runKey":"run_42","state":"reserved"}]`},
		{"seal", keyFields, `"entry":{"componentId":"once","runKey":"run_42","state":"fenced"}`},
		{"start", keyFields + `,"definitionDigest":"` + testDigest + `"`, `"entry":{"componentId":"once","runKey":"run_42","state":"created"}`},
		{"settle", keyFields + `,"open":true`, `"outcome":{"componentId":"once","runKey":"run_42","runDefinitionDigest":"` +
			testDigest + `","executionEvidenceRef":"job-result","sourceGeneration":"7","sourceRevision":"11","state":"succeeded","imageDigest":"` +
			testDigest + `","runtimeImageDigest":"` + testDigest + `","completedAt":` + testTimeJSON + `}`},
		{"measure_closed", "", `"measurement":{"readyAt":"2026-12-05T07:08:09.029000000Z","measuredAt":"2026-12-05T07:08:09.030000000Z","evidenceRef":"` + testEvidence + `"}`},
		{"attest_closed", `,"observedAt":` + testTimeJSON, `"proof":` + proof},
		{"open", `,"observedAt":` + testTimeJSON + `,"proofs":[` + proof + `]`, `"gate":{"pair":` + pairJSON() + `,"open":true}`},
		{"read_open", "", `"gate":{"pair":` + pairJSON() + `,"open":true}`},
	}
	for _, tc := range cases {
		t.Run(tc.action, func(t *testing.T) {
			w := post(handler, peer, packet(tc.action, tc.fields), nil)
			if want := `{"version":1,"action":"` + tc.action + `",` + tc.reply + `}`; w.Code != http.StatusOK || !equalJSON(w.Body.String(), want) {
				t.Fatalf("got %d %s, want 200 %s", w.Code, w.Body, want)
			}
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatal(got)
			}
			want := dispatched{action: tc.action, gate: jobledger.Gate{Scope: testScope, Pair: testPair,
				ControllerID: cfg.ControllerID, Open: tc.action == "start" || tc.action == "settle"}}
			switch tc.action {
			case "seal", "start", "settle":
				want.key = testKey
				if tc.action == "start" {
					want.definition = testDigest
				}
			case "attest_closed":
				want.signer, want.observed = cfg.Signer, testTime
			case "open":
				want.observed, want.proofs = testTime, []fenceproof.Proof{testProof}
			}
			if !reflect.DeepEqual(owner.call, want) {
				t.Fatalf("dispatch = %+v, want %+v", owner.call, want)
			}
		})
	}
	owner.empty = true
	empty := post(handler, peer, packet("pending", ""), nil)
	if empty.Code != http.StatusOK || !equalJSON(empty.Body.String(), `{"version":1,"action":"pending","pending":[]}`) {
		t.Fatalf("empty pending: %d %s", empty.Code, empty.Body)
	}
	owner.emptyWindow = true
	measured := post(handler, peer, packet("measure_closed", ""), nil)
	if measured.Code != http.StatusOK || !strings.Contains(measured.Body.String(), `"readyAt":"2026-12-05T07:08:09.031000000Z"`) {
		t.Fatalf("first closed checkpoint with no common instant: %d %s", measured.Code, measured.Body)
	}
	owner.alreadyOpen = true
	replayed := post(handler, peer, packet("close", ""), nil)
	if replayed.Code != http.StatusOK || !strings.Contains(replayed.Body.String(), `"open":true`) {
		t.Fatalf("close replay: %d %s", replayed.Code, replayed.Body)
	}
}

func TestOwnerControlRejectsMalformedOrUnboundRequests(t *testing.T) {
	owner := &fakeOwner{}
	handler := newHandler(t, testConfig(t), owner)
	peer := testTLS(t, testPeer)
	foreignPeer := testTLS(t, "spiffe://iori.test/controllers/other")
	multiplePeer := testTLS(t, testPeer, "spiffe://iori.test/controllers/other")
	unverifiedPeer := *peer
	unverifiedPeer.VerifiedChains = nil
	valid := packet("close", "")
	mutation := func(name, value string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Add(name, value) }
	}
	const bad = http.StatusBadRequest
	const denied = http.StatusForbidden
	for _, tc := range []struct {
		name   string
		peer   *tls.ConnectionState
		body   string
		mutate func(*http.Request)
		status int
	}{
		{"no TLS", nil, valid, nil, denied},
		{"unverified leaf", &unverifiedPeer, valid, nil, denied},
		{"other URI", foreignPeer, valid, nil, denied},
		{"multiple URI SANs", multiplePeer, valid, nil, denied},
		{"bearer", peer, valid, mutation("Authorization", "Bearer private"), bad},
		{"proxy credential", peer, valid, mutation("Proxy-Authorization", "Basic private"), bad},
		{"cookie", peer, valid, mutation("Cookie", "auth=private"), bad},
		{"content encoding", peer, valid, mutation("Content-Encoding", "gzip"), bad},
		{"incorrect media", peer, valid, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType},
		{"multiple media headers", peer, valid, mutation("Content-Type", "application/json"), http.StatusUnsupportedMediaType},
		{"query", peer, valid, func(r *http.Request) { r.URL.RawQuery = "controllerId=caller" }, bad},
		{"trailers", peer, valid, func(r *http.Request) { r.Trailer = http.Header{"Authorization": []string{"private"}} }, bad},
		{"GET", peer, valid, func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed},
		{"encoded path", peer, valid, func(r *http.Request) { r.URL.RawPath = "/v1/%63ontrol" }, http.StatusNotFound},
		{"path suffix", peer, valid, func(r *http.Request) { r.URL.Path += "/" }, http.StatusNotFound},
		{"oversize declared", peer, strings.Repeat(" ", 2<<20+1), nil, http.StatusRequestEntityTooLarge},
		{"oversize stream", peer, strings.Repeat(" ", 2<<20+1), func(r *http.Request) { r.ContentLength = -1 }, http.StatusRequestEntityTooLarge},
		{"other action", peer, packet("create", ""), nil, bad},
		{"other version", peer, strings.Replace(valid, `"version":1`, `"version":2`, 1), nil, bad},
		{"foreign scope", peer, packet("close", `,"scope":{"ownerId":"other"}`), nil, bad},
		{"caller controller", peer, packet("close", `,"controllerId":"evil"`), nil, bad},
		{"caller gate state", peer, packet("close", `,"open":true`), nil, bad},
		{"duplicate action", peer, packet("close", `,"action":"close"`), nil, bad},
		{"duplicate escaped pair field", peer, strings.Replace(valid, `"specRevision":"11"`, `"specRevision":"11","specRevi\u0073ion":"11"`, 1), nil, bad},
		{"numeric generation", peer, strings.Replace(valid, `"7"`, `7`, 1), nil, bad},
		{"zero generation", peer, strings.Replace(valid, `"7"`, `"0"`, 1), nil, bad},
		{"noncanonical revision", peer, strings.Replace(valid, `"11"`, `"011"`, 1), nil, bad},
		{"invalid UTF-8", peer, valid + "\xff", nil, bad},
		{"trailing document", peer, valid + " {}", nil, bad},
		{"case changed", peer, strings.Replace(valid, `"pair"`, `"Pair"`, 1), nil, bad},
		{"start render", peer, packet("start", `,"componentId":"once","runKey":"run_42","definitionDigest":"`+testDigest+`","podTemplate":{}`), nil, bad},
		{"start placement", peer, packet("start", `,"componentId":"once","runKey":"run_42","definitionDigest":"`+testDigest+`","namespace":"ignored"`), nil, bad},
		{"start needs definition", peer, packet("start", `,"componentId":"once","runKey":"run_42"`), nil, bad},
		{"settle requires gate state", peer, packet("settle", `,"componentId":"once","runKey":"run_42"`), nil, bad},
		{"settle denies outcome input", peer, packet("settle", `,"componentId":"once","runKey":"run_42","open":false,"outcome":{}`), nil, bad},
		{"seal requires valid run key", peer, packet("seal", `,"componentId":"once","runKey":"bad/key"`), nil, bad},
		{"seal rejects definition", peer, packet("seal", `,"componentId":"once","runKey":"run_42","definitionDigest":"`+testDigest+`"`), nil, bad},
		{"short timestamp", peer, packet("attest_closed", `,"observedAt":"2026-12-05T07:08:09.030Z"`), nil, bad},
		{"time offset", peer, packet("attest_closed", `,"observedAt":"2026-12-05T10:08:09.030000000+03:00"`), nil, bad},
		{"sub-millisecond", peer, packet("attest_closed", `,"observedAt":"2026-12-05T07:08:09.030000001Z"`), nil, bad},
		{"timestamp before epoch", peer, packet("attest_closed", `,"observedAt":"1969-12-31T23:59:59.000000000Z"`), nil, bad},
		{"no proofs", peer, packet("open", `,"observedAt":`+testTimeJSON), nil, bad},
		{"null proofs", peer, packet("open", `,"observedAt":`+testTimeJSON+`,"proofs":null`), nil, bad},
		{"empty proofs", peer, packet("open", `,"observedAt":`+testTimeJSON+`,"proofs":[]`), nil, bad},
		{"missing proof fields", peer, packet("open", `,"observedAt":`+testTimeJSON+`,"proofs":[{"target":{"kind":"jobs","targetId":"job-target"},"attestation":"abc"}]`), nil, bad},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := post(handler, tc.peer, tc.body, tc.mutate)
			if w.Code != tc.status || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("got %d %s, want %d", w.Code, w.Body, tc.status)
			}
			if owner.calls.Load() != 0 {
				t.Fatal("rejected request reached owner")
			}
		})
	}
}

func TestOwnerControlBoundsProofCountAndPreservesProofs(t *testing.T) {
	owner := &fakeOwner{}
	handler := newHandler(t, testConfig(t), owner)
	peer := testTLS(t, testPeer)
	items := make([]string, store.MaxFenceTargets+1)
	want := make([]fenceproof.Proof, len(items))
	for i := range items {
		kind := "routes"
		mechanism := "previous_writer_stopped"
		target := fmt.Sprintf("test-target-%d", i)
		if i == 0 {
			kind, mechanism, target = "jobs", "fenced_at_owner", testScope.TargetID
		}
		items[i] = fmt.Sprintf(`{"target":{"kind":%q,"targetId":%q},"mechanism":%q,"evidenceRef":"proof-ref","attestation":"abc.def.ghi"}`, kind, target, mechanism)
		want[i] = fenceproof.Proof{Target: store.FenceTarget{Kind: kind, TargetID: target}, Mechanism: mechanism, EvidenceRef: "proof-ref", Attestation: "abc.def.ghi"}
	}
	payload := func(proofs []string) string {
		return packet("open", `,"observedAt":`+testTimeJSON+`,"proofs":[`+strings.Join(proofs, ",")+`]`)
	}
	for _, rejected := range [][]string{items, {items[0], items[0]}} {
		w := post(handler, peer, payload(rejected), nil)
		if w.Code != http.StatusBadRequest || owner.calls.Load() != 0 {
			t.Fatalf("invalid proof inventory reached owner: %d %s", w.Code, w.Body)
		}
	}
	w := post(handler, peer, payload(items[:store.MaxFenceTargets]), nil)
	if w.Code != http.StatusOK || !reflect.DeepEqual(owner.call.proofs, want[:store.MaxFenceTargets]) {
		t.Fatalf("maximum proof inventory: %d %s", w.Code, w.Body)
	}
}

func TestOwnerControlCancelsOwnerCallOnDeadline(t *testing.T) {
	owner := &fakeOwner{waitDeadline: true}
	cfg := testConfig(t)
	cfg.Timeout = 20 * time.Millisecond
	w := post(newHandler(t, cfg, owner), testTLS(t, testPeer), packet("close", ""), nil)
	if w.Code != http.StatusServiceUnavailable || owner.calls.Load() != 1 {
		t.Fatalf("owner deadline result: %d %s, calls %d", w.Code, w.Body, owner.calls.Load())
	}
}

func TestOwnerControlUsesMutualTLS(t *testing.T) {
	authority := newCA(t)
	client := newPeer(t, authority, testPeer)
	foreign := newPeer(t, authority, "spiffe://iori.test/controllers/another")
	untrusted := newPeer(t, newCA(t), testPeer)
	owner := &fakeOwner{}
	server := httptest.NewUnstartedServer(newHandler(t, testConfig(t), owner))
	roots := x509.NewCertPool()
	roots.AddCert(authority.cert)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	serverRoots := x509.NewCertPool()
	serverRoots.AddCert(server.Certificate())
	for _, tc := range []struct {
		name string
		peer []tls.Certificate
		want int
	}{
		{"approved", []tls.Certificate{client}, http.StatusOK},
		{"wrong URI", []tls.Certificate{foreign}, http.StatusForbidden},
		{"unknown CA", []tls.Certificate{untrusted}, 0},
		{"without client cert", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := &http.Transport{TLSClientConfig: &tls.Config{Certificates: tc.peer, RootCAs: serverRoots, MinVersion: tls.VersionTLS13}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			response, err := client.Post(server.URL+Path, "application/json", strings.NewReader(packet("close", "")))
			if tc.want == 0 {
				if err == nil {
					response.Body.Close()
					t.Fatal("TLS handshake unexpectedly passed")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != tc.want {
				t.Fatalf("got %d, want %d", response.StatusCode, tc.want)
			}
		})
	}
	if got := owner.calls.Load(); got != 1 {
		t.Fatalf("owner called %d times, want one authorized call", got)
	}
}

func TestOwnerControlMapsFailuresAndRejectsForeignOwnerOutput(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{jobledger.ErrInvalid, http.StatusBadRequest},
		{jobledger.ErrDenied, http.StatusForbidden},
		{jobledger.ErrStale, http.StatusConflict},
		{jobledger.ErrConflict, http.StatusConflict},
		{jobledger.ErrOutcomePending, http.StatusConflict},
		{jobledger.ErrUnavailable, http.StatusServiceUnavailable},
		{jobledger.ErrSlotEmpty, http.StatusServiceUnavailable},
		{context.DeadlineExceeded, http.StatusServiceUnavailable},
		{errors.New("private owner error"), http.StatusServiceUnavailable},
	} {
		t.Run(tc.err.Error(), func(t *testing.T) {
			owner := &fakeOwner{err: fmt.Errorf("private details: %w", tc.err)}
			w := post(newHandler(t, testConfig(t), owner), testTLS(t, testPeer), packet("close", ""), nil)
			if w.Code != tc.want || strings.Contains(w.Body.String(), "private") {
				t.Fatalf("got %d %s, want %d without internal details", w.Code, w.Body, tc.want)
			}
		})
	}
	owner := &fakeOwner{foreign: true}
	handler := newHandler(t, testConfig(t), owner)
	peer := testTLS(t, testPeer)
	for _, action := range []string{"close", "pending", "measure_closed", "attest_closed"} {
		fields := ""
		if action == "attest_closed" {
			fields = `,"observedAt":` + testTimeJSON
		}
		w := post(handler, peer, packet(action, fields), nil)
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "foreign") {
			t.Fatalf("%s got %d %s", action, w.Code, w.Body)
		}
	}
}

func TestOwnerControlRejectsInvalidInstallation(t *testing.T) {
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Scope = jobledger.Scope{} },
		func(c *Config) { c.Scope.Address.AccountID = "INVALID" },
		func(c *Config) { c.PeerURI = "https://iori.test/controller" },
		func(c *Config) { c.ControllerID = "" },
		func(c *Config) { c.Signer = nil },
		func(c *Config) { c.Timeout = -time.Second },
	} {
		cfg := testConfig(t)
		mutate(&cfg)
		if _, err := New(cfg, &fakeOwner{}); !errors.Is(err, jobledger.ErrInvalid) {
			t.Fatalf("invalid config %+v returned %v", cfg, err)
		}
	}
	var owner *fakeOwner
	if _, err := New(testConfig(t), owner); !errors.Is(err, jobledger.ErrInvalid) {
		t.Fatalf("typed nil owner returned %v", err)
	}
}

func testConfig(t *testing.T) Config {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := fenceproof.NewSigner("iori-test", "owner-test", "job-key", private,
		[]fenceproof.Scope{{Kind: "jobs", TargetID: testScope.TargetID, Mechanism: "fenced_at_owner"}})
	if err != nil {
		t.Fatal(err)
	}
	return Config{Scope: testScope, ControllerID: "controller-7", PeerURI: testPeer, Signer: signer}
}

func newHandler(t *testing.T, cfg Config, owner Owner) http.Handler {
	t.Helper()
	handler, err := New(cfg, owner)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func pairJSON() string {
	return `{"assignmentGeneration":"7","specRevision":"11","protectedTargetsDigest":"` + testDigest + `"}`
}

func packet(action, fields string) string {
	return `{"version":1,"action":"` + action + `","pair":` + pairJSON() + fields + `}`
}

func post(handler http.Handler, tlsState *tls.ConnectionState, body string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(body))
	r.TLS = tlsState
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	if mutate != nil {
		mutate(r)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func equalJSON(a, b string) bool {
	var left, right any
	return json.Unmarshal([]byte(a), &left) == nil && json.Unmarshal([]byte(b), &right) == nil && reflect.DeepEqual(left, right)
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func testTLS(t *testing.T, uris ...string) *tls.ConnectionState {
	t.Helper()
	ca := newCA(t)
	leaf := newPeer(t, ca, uris...).Leaf
	return &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca.cert}}}
}

func newCA(t *testing.T) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Iori test CA"}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cert := newCert(t, template, template, &key.PublicKey, key)
	return testCA{cert, key}
}

func newPeer(t *testing.T, ca testCA, uris ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	for _, raw := range uris {
		uri, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, uri)
	}
	leaf := newCert(t, template, ca.cert, &key.PublicKey, ca.key)
	return tls.Certificate{Certificate: [][]byte{leaf.Raw, ca.cert.Raw}, PrivateKey: key, Leaf: leaf}
}

func newCert(t *testing.T, template, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

type dispatched struct {
	action     string
	gate       jobledger.Gate
	key        jobledger.Key
	definition string
	signer     *fenceproof.Signer
	observed   time.Time
	proofs     []fenceproof.Proof
}

type fakeOwner struct {
	calls                                                  atomic.Int32
	call                                                   dispatched
	err                                                    error
	empty, emptyWindow, alreadyOpen, foreign, waitDeadline bool
}

func (f *fakeOwner) received(call dispatched) error {
	f.call = call
	f.calls.Add(1)
	return f.err
}

func (f *fakeOwner) Close(ctx context.Context, gate jobledger.Gate) (jobledger.Gate, error) {
	err := f.received(dispatched{action: "close", gate: gate})
	if f.waitDeadline {
		<-ctx.Done()
		err = ctx.Err()
	}
	gate.Open = f.alreadyOpen
	if f.foreign {
		gate.Scope.OwnerID = "foreign"
	}
	return gate, err
}

func (f *fakeOwner) Pending(_ context.Context, gate jobledger.Gate) ([]jobledger.Entry, error) {
	err := f.received(dispatched{action: "pending", gate: gate})
	if f.empty {
		return nil, err
	}
	return []jobledger.Entry{f.entry(jobledger.Reserved)}, err
}

func (f *fakeOwner) Seal(_ context.Context, gate jobledger.Gate, key jobledger.Key) (jobledger.Entry, error) {
	return f.entry(jobledger.Fenced), f.received(dispatched{action: "seal", gate: gate, key: key})
}

func (f *fakeOwner) Start(_ context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (jobledger.Entry, error) {
	return f.entry(jobledger.Created), f.received(dispatched{action: "start", gate: gate, key: key, definition: definition})
}

func (f *fakeOwner) Settle(_ context.Context, gate jobledger.Gate, key jobledger.Key) (jobledger.OutcomeRecord, error) {
	ticket := f.entry(jobledger.Created).Ticket
	ticket.Pair, ticket.ImageDigest = testPair, testDigest
	return jobledger.OutcomeRecord{Ticket: ticket, JobUID: "private-job-uid", Outcome: jobledger.TerminalOutcome{
		State: jobledger.Succeeded, CompletedAt: testTime, ExecutionEvidenceRef: "job-result",
		OutcomeRef: "private-outcome-reference", RuntimeImageDigest: testDigest,
	}}, f.received(dispatched{action: "settle", gate: gate, key: key})
}

func (f *fakeOwner) MeasureClosed(_ context.Context, gate jobledger.Gate) (jobledger.ClosedFence, error) {
	err := f.received(dispatched{action: "measure_closed", gate: gate})
	if f.foreign {
		gate.Scope.OwnerID = "foreign"
	}
	ready := testTime.Add(-time.Millisecond)
	if f.emptyWindow {
		ready = testTime.Add(time.Millisecond)
	}
	return jobledger.ClosedFence{Gate: gate, ReadyAt: ready, MeasuredAt: testTime, EvidenceRef: testEvidence}, err
}

func (f *fakeOwner) AttestClosed(_ context.Context, gate jobledger.Gate, observed time.Time, signer *fenceproof.Signer) (fenceproof.Proof, error) {
	proof := testProof
	if f.foreign {
		proof.Target.TargetID = "foreign"
	}
	return proof, f.received(dispatched{action: "attest_closed", gate: gate, observed: observed, signer: signer})
}

func (f *fakeOwner) Open(_ context.Context, gate jobledger.Gate, barrier jobledger.BarrierSubmission) (jobledger.Gate, error) {
	err := f.received(dispatched{action: "open", gate: gate, observed: barrier.ObservedAt, proofs: barrier.Proofs})
	gate.Open = true
	return gate, err
}

func (f *fakeOwner) ReadOpen(_ context.Context, gate jobledger.Gate) (jobledger.Gate, error) {
	err := f.received(dispatched{action: "read_open", gate: gate})
	gate.Open = true
	return gate, err
}

func (f *fakeOwner) entry(state jobledger.State) jobledger.Entry {
	entry := jobledger.Entry{State: state, Ticket: jobledger.Ticket{Scope: testScope, Key: testKey, DefinitionDigest: testDigest,
		ControllerID: "private-controller", Slot: jobledger.Slot{Name: "private-kubernetes-name"}, RunMarker: "private-run-marker"},
		Object: jobledger.Physical{UID: "private-object-uid"}}
	if f.foreign {
		entry.Ticket.Scope.OwnerID = "foreign"
	}
	return entry
}

func TestScopedControlRejectsCrossedJobBeforeCloseOrSettlement(t *testing.T) {
	cfg := testConfig(t)
	f := &fakeOwner{}
	handler := newHandler(t, cfg, f)
	peer := testTLS(t, testPeer)
	scope := ownercontrol.Scope{InstallationID: cfg.Scope.InstallationID, ControllerID: cfg.ControllerID,
		Address: fenceproof.Address(cfg.Scope.Address), Target: store.FenceTarget{Kind: "jobs", TargetID: cfg.Scope.TargetID}}
	crossed := scope
	crossed.Address.EnvironmentID = "ien-00000000000000002"
	scoped := func(scope ownercontrol.Scope, payload string) *httptest.ResponseRecorder {
		raw, err := ownercontrol.Wrap(scope, json.RawMessage(payload))
		if err != nil {
			t.Fatal(err)
		}
		return post(handler, peer, string(raw), func(r *http.Request) { r.URL.Path = ownercontrol.Path })
	}
	for _, payload := range []string{
		packet("close", ""),
		packet("pending", ""),
		packet("settle", `,"componentId":"once","runKey":"run_42","open":false`),
	} {
		if w := scoped(crossed, payload); w.Code != http.StatusForbidden || f.calls.Load() != 0 {
			t.Fatalf("crossed scope: status %d, calls %d", w.Code, f.calls.Load())
		}
	}
	payload := packet("close", "")
	current := scoped(scope, payload)
	inner, err := ownercontrol.Unwrap(current.Body.Bytes(), scope)
	legacy := post(handler, peer, payload, nil)
	if current.Code != http.StatusOK || legacy.Code != http.StatusOK || err != nil ||
		string(inner) != legacy.Body.String() || f.calls.Load() != 2 {
		t.Fatalf("scoped or legacy request failed: %d %d %v %d", current.Code, legacy.Code, err, f.calls.Load())
	}
}
