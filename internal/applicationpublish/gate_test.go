// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationpublish

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	testSource  = "172.18.0.2:30555"
	testApp     = "iap-0123456789abcdefg"
	testAccount = "acc0123456789abcdefg"
	testSubject = "user:usr0123456789abcdefg"
	testAddress = PublicPrefix + testApp + ":importImage"
	testDigest  = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	testImport  = testSource + "/iori/imports/demo@" + testDigest
	testTarget  = Destination + "/iori/apps/" + testAccount + "--" + testApp + "@" + testDigest
)

type gateFixture struct {
	t             *testing.T
	actor         access.Actor
	registration  store.Registration
	granted       bool
	fail          error
	denyAuth      error
	queueErr      error
	calls, checks int
	state         string
	result        Result
	gate          *Gate
}

func newFixture(t *testing.T) *gateFixture {
	t.Helper()
	fixture := &gateFixture{
		t: t, granted: true,
		actor: access.Actor{SubjectID: testSubject, AccountID: testAccount, Level: 2, ExpiresAt: time.Now().Add(time.Minute)},
		registration: store.Registration{Confirmed: true, ParentConfirmed: true, NativeSourceVersion: time.Now().Truncate(time.Microsecond),
			Address: store.Address{AccountID: testAccount, ProjectID: "prj0123456789abcdefg", ApplicationID: testApp}},
		state: "published", result: Result{State: "published", Image: testTarget},
	}
	var err error
	fixture.gate, err = NewGate(testSource, KindInstallationID, fixture, fixture, fixture)
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f *gateFixture) Authenticate(_ context.Context, bearer string) (access.Actor, error) {
	if bearer != "opaque-session" {
		f.t.Fatal("incorrect user credential")
	}
	return f.actor, f.denyAuth
}

func (f *gateFixture) GetRegistration(_ context.Context, rpc, id string) (store.Registration, error) {
	if rpc != store.ConfirmApplicationRPC || id != testApp {
		f.t.Fatal("wrong database scope")
	}
	return f.registration, nil
}

func (f *gateFixture) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	f.checks++
	if actor != f.actor || object != "iori_application:"+testApp || relation != "v_publishimagerepository" {
		f.t.Fatal("wrong IAM scope")
	}
	return f.granted, f.fail
}

func (f *gateFixture) ImageImportTokenID(_ context.Context, actor access.Actor) (string, error) {
	if actor != f.actor {
		f.t.Fatal("wrong requester")
	}
	return "token-id", nil
}

func (f *gateFixture) RequestImageImport(_ context.Context, intent store.ImageImportIntent, permit store.ImageImportPermit) (string, error) {
	f.calls++
	if intent != (store.ImageImportIntent{Installation: KindInstallationID, Address: f.registration.Address, Digest: testDigest, Source: testImport}) ||
		permit.Subject != testSubject || permit.TokenID != "token-id" || permit.ID == "" ||
		!permit.RegistrationVersion.Equal(f.registration.NativeSourceVersion) || permit.Expires.After(f.actor.ExpiresAt) ||
		permit.Expires.After(time.Now().Add(PermitLifetime)) {
		f.t.Fatal("unexpected durable image import request")
	}
	return f.state, f.queueErr
}

func request(method, path string, value any) *http.Request {
	data, _ := json.Marshal(value)
	r := httptest.NewRequest(method, path, bytes.NewReader(data))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func (f *gateFixture) call(r *http.Request) *httptest.ResponseRecorder {
	f.t.Helper()
	r.Header.Add("Authorization", "Bearer opaque-session")
	w := httptest.NewRecorder()
	f.gate.Mount(http.NotFoundHandler(), func() bool { return true }).ServeHTTP(w, r)
	if strings.Contains(w.Body.String(), "opaque-session") || w.Header().Get("Cache-Control") != "no-store" {
		f.t.Fatal("unsafe response")
	}
	return w
}

func TestPipelineValidatesEveryRequestAndStoresOnlyTheRevocationKey(t *testing.T) {
	f := newFixture(t)
	r := func() *http.Request { return request("POST", testAddress, Import{testImport}) }
	f.state = "pending"
	if got := f.call(r()); got.Code != 202 || strings.TrimSpace(got.Body.String()) != `{"state":"pending"}` {
		t.Fatalf("pending %d", got.Code)
	}
	f.state = "published"
	got := f.call(r())
	if got.Code != 200 || !strings.Contains(got.Body.String(), testTarget) {
		t.Fatalf("published %d", got.Code)
	}
	f.granted = false
	if got = f.call(r()); got.Code != 403 || got.Body.Len() != 0 || f.calls != 2 || f.checks != 3 {
		t.Fatal("stale access after revocation")
	}
}

func TestPipelineRejectsInvalidPrincipalScopeOrSourceBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		mutate func(*gateFixture, *http.Request)
	}{
		{"wrong-account", 403, func(f *gateFixture, _ *http.Request) { f.actor.AccountID = "acc00000000000000001" }},
		{"service", 403, func(f *gateFixture, _ *http.Request) { f.actor.SubjectID = "service_account:sva00000000000000001" }},
		{"step-up", 403, func(f *gateFixture, _ *http.Request) { f.actor.Level = 1 }},
		{"expired", 403, func(f *gateFixture, _ *http.Request) { f.actor.ExpiresAt = time.Now().Add(-time.Minute) }},
		{"inactive", 401, func(f *gateFixture, _ *http.Request) { f.denyAuth = access.ErrUnauthenticated }},
		{"draft", 403, func(f *gateFixture, _ *http.Request) { f.registration.Confirmed = false }},
		{"unversioned", 403, func(f *gateFixture, _ *http.Request) { f.registration.NativeSourceVersion = time.Time{} }},
		{"wrong-app", 403, func(f *gateFixture, _ *http.Request) { f.registration.Address.ApplicationID = "iap-00000000000000001" }},
		{"collection", 404, func(_ *gateFixture, r *http.Request) { r.URL.RawQuery = "namespace=other" }},
		{"token-alias", 401, func(_ *gateFixture, r *http.Request) { r.Header.Set("Authorization", "Bearer other") }},
		{"denied", 403, func(f *gateFixture, _ *http.Request) { f.granted = false }},
		{"iam-unavailable", 503, func(f *gateFixture, _ *http.Request) { f.fail = errors.New("unavailable") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			r := request("POST", testAddress, Import{testImport})
			tc.mutate(f, r)
			if w := f.call(r); w.Code != tc.code || f.calls != 0 || w.Body.Len() != 0 {
				t.Fatalf("got status %d with %d orders", w.Code, f.calls)
			}
		})
	}
	f := newFixture(t)
	for _, source := range []string{"", testSource + "/iori/imports/demo:latest", testTarget, "other.test:5000/iori/imports/demo@" + testDigest, testSource + "/iori/imports/nested/demo@" + testDigest, testSource + "/iori/iori-launch-init@" + testDigest} {
		if w := f.call(request("POST", testAddress, Import{source})); w.Code != 400 || f.calls != 0 {
			t.Fatalf("invalid source allowed: %d", w.Code)
		}
	}
	for _, body := range []string{`{"source":"x","source":"y"}`, `{"Source":"x"}`, `{"source":"a","accountId":"a"}`, `{"source":"a"}{}`} {
		if Decode([]byte(body), &Import{}) {
			t.Fatal("noncanonical input accepted")
		}
	}
}

func TestPipelineNeverConfirmsUnavailableOrUnknownQueueState(t *testing.T) {
	for _, scenario := range []struct {
		state  string
		err    error
		status int
	}{
		{"unknown", nil, 503}, {"published", errors.New("WAL unavailable"), 503}, {"", store.ErrImageImportConflict, 422},
	} {
		f := newFixture(t)
		f.state, f.queueErr = scenario.state, scenario.err
		if w := f.call(request("POST", testAddress, Import{testImport})); w.Code != scenario.status || w.Body.Len() != 0 {
			t.Fatalf("invalid receipt exposed: %d", w.Code)
		}
	}
}

func (f *gateFixture) Reconcile(_ context.Context, request ReconcileRequest) (Result, error) {
	f.calls++
	if request.Order != (Order{testAccount, testApp, testSubject, testImport}) || request.Installation != KindInstallationID {
		f.t.Fatal("invalid worker request")
	}
	return f.result, nil
}

func peer(t *testing.T, uri string) *tls.ConnectionState {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute),
		Subject: pkix.Name{CommonName: "fixture"}, SerialNumber: big.NewInt(1), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature}
	raw, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &signer.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}, PeerCertificates: []*x509.Certificate{leaf}}
}

func TestPublisherOnlyAcceptsAuthenticatedGatewayAndExactResult(t *testing.T) {
	f := newFixture(t)
	handler := ownerHandler(testSource, KindInstallationID, f)
	for _, tc := range []struct {
		state  *tls.ConnectionState
		bearer bool
		want   int
	}{
		{nil, false, 403}, {peer(t, OwnerURI), false, 403}, {peer(t, ClientURI), true, 403}, {peer(t, ClientURI), false, 200},
	} {
		r := request("POST", OwnerPath, ReconcileRequest{
			Order: Order{testAccount, testApp, testSubject, testImport}, Installation: KindInstallationID,
		})
		r.TLS = tc.state
		if tc.bearer {
			r.Header.Set("Authorization", "Bearer opaque-session")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("got %d want %d", w.Code, tc.want)
		}
	}
	if f.calls != 1 {
		t.Fatalf("got %d orders", f.calls)
	}
}

func TestPublisherRejectsForeignAndExpiredPermitsBeforeReconciliation(t *testing.T) {
	f := newFixture(t)
	handler := ownerHandler(testSource, KindInstallationID, f)
	for _, tc := range []struct {
		installation string
		deadline     time.Time
		status       int
	}{
		{"foreign", time.Now().Add(time.Second), 400},
		{KindInstallationID, time.Now().Add(-time.Second), 409},
		{KindInstallationID, time.Now().Add(time.Minute), 409},
	} {
		r := request("POST", OwnerPath, ReconcileRequest{Order: Order{testAccount, testApp, testSubject, testImport},
			Installation: tc.installation, PermitUntil: tc.deadline.UTC()})
		r.TLS = peer(t, ClientURI)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status || f.calls != 0 {
			t.Fatalf("unsafe permit dispatched, got status %d and %d calls", w.Code, f.calls)
		}
	}
}
