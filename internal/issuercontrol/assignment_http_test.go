// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package issuercontrol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/applicationpublish"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type assignmentTestAPI struct {
	intent  AssignmentIntent
	batch   []AssignmentIntent
	expires time.Time
	report  AssignmentResult
	calls   int
}

func (a *assignmentTestAPI) Pull(ctx context.Context) ([]AssignmentIntent, error) {
	a.calls++
	return a.batch, ctx.Err()
}

func (a *assignmentTestAPI) Recheck(ctx context.Context, ref AssignmentRef) (AssignmentPermit, error) {
	a.calls++
	if ref != a.intent.Ref {
		return AssignmentPermit{}, ErrInvalidAssignment
	}
	return AssignmentPermit{Ref: ref, ValidUntil: a.expires}, ctx.Err()
}

func (a *assignmentTestAPI) Report(ctx context.Context, result AssignmentResult) error {
	a.calls++
	if err := result.ValidateFor(a.intent); err != nil {
		return err
	}
	a.report = result
	return ctx.Err()
}

func TestAssignmentHandlerChecksMTLSAndTypedRequests(t *testing.T) {
	keys := newAssignmentTLSFixture(t)
	server := keys.issue(t, AssignmentAPIServerURI, []string{applicationpublish.AuthorityDNS}, x509.ExtKeyUsageServerAuth)
	issuer := keys.issue(t, AssignmentIssuerURI, nil, x509.ExtKeyUsageClientAuth)
	other := keys.issue(t, applicationpublish.PublisherClientURI, nil, x509.ExtKeyUsageClientAuth)
	state, err := assignmentTLSHandshake(t, keys, server, issuer)
	if err != nil || !IsAssignmentPeer(&state) || !state.HandshakeComplete {
		t.Fatalf("installed issuer could not authenticate: %v", err)
	}
	foreign, err := assignmentTLSHandshake(t, keys, server, other)
	if err != nil || IsAssignmentPeer(&foreign) {
		t.Fatalf("TLS did not exercise the unrelated verified caller: %v", err)
	}
	api := &assignmentTestAPI{intent: assignmentTestIntent(t, AssignmentRetire)}
	api.batch = []AssignmentIntent{api.intent}
	api.expires = time.Now().UTC().Add(10 * time.Second)
	handler, err := NewAssignmentHandler(api, assignmentTestInstallation, assignmentTestCluster)
	if err != nil {
		t.Fatal(err)
	}
	result := AssignmentResult{Ref: api.intent.Ref, Action: AssignmentRetire, IssuerUID: assignmentTestIssuerUID}
	encode := func(v any) []byte {
		t.Helper()
		body, err := encodeAssignment(v)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	request := func(path string, raw []byte, peer *tls.ConnectionState, mutate func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.TLS = peer
		req.Header.Set("Content-Type", "application/json")
		if mutate != nil {
			mutate(req)
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
	for _, tc := range []struct {
		name   string
		path   string
		body   []byte
		peer   *tls.ConnectionState
		mutate func(*http.Request)
		want   int
	}{
		{"without TLS", AssignmentPullPath, []byte(`{}`), nil, nil, http.StatusForbidden},
		{"image publisher certificate", AssignmentPullPath, []byte(`{}`), &foreign, nil, http.StatusForbidden},
		{"user bearer", AssignmentPullPath, []byte(`{}`), &state, func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer sample")
		}, http.StatusForbidden},
		{"cookie", AssignmentPullPath, []byte(`{}`), &state, func(r *http.Request) {
			r.Header.Set("Cookie", "sample=1")
		}, http.StatusForbidden},
		{"different method", AssignmentPullPath, []byte(`{}`), &state, func(r *http.Request) { r.Method = http.MethodGet }, http.StatusNotFound},
		{"query", AssignmentPullPath + "?extra=1", []byte(`{}`), &state, nil, http.StatusNotFound},
		{"body extra field", AssignmentPullPath, []byte(`{"extra":false}`), &state, nil, http.StatusBadRequest},
		{"noncanonical", AssignmentPullPath, []byte(`{ }`), &state, nil, http.StatusBadRequest},
		{"oversized", AssignmentPullPath, bytes.Repeat([]byte(" "), assignmentRequestLimit+1), &state, nil, http.StatusBadRequest},
		{"duplicate key", AssignmentRecheckPath, []byte(`{"digest":"","id":"a","id":"b"}`), &state, nil, http.StatusBadRequest},
		{"invalid report", AssignmentReportPath, []byte(`{}`), &state, nil, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if out := request(tc.path, tc.body, tc.peer, tc.mutate); out.Code != tc.want {
				t.Fatalf("got %d, expected %d", out.Code, tc.want)
			}
		})
	}
	if api.calls != 0 {
		t.Fatal("a rejected HTTP request reached central storage")
	}

	pulled := request(AssignmentPullPath, []byte(`{}`), &state, nil)
	var batch assignmentBatch
	if pulled.Code != http.StatusOK || !jwsv1.DecodeCanonical(pulled.Body.Bytes(), &batch) ||
		len(batch.Intents) != 1 || batch.Intents[0].Ref != api.intent.Ref {
		t.Fatal("missing exact assignment batch")
	}
	rechecked := request(AssignmentRecheckPath, encode(api.intent.Ref), &state, nil)
	var permit AssignmentPermit
	if rechecked.Code != http.StatusOK || !jwsv1.DecodeCanonical(rechecked.Body.Bytes(), &permit) ||
		permit.Validate(api.intent.Ref, time.Now()) != nil {
		t.Fatal("missing current assignment permit")
	}
	for range 2 {
		reported := request(AssignmentReportPath, encode(result), &state, nil)
		if reported.Code != http.StatusOK || reported.Body.String() != "{}" || api.report != result {
			t.Fatal("report did not acknowledge the exact old Issuer")
		}
	}

	otherResult := result
	otherResult.IssuerUID = assignmentTestOtherUID
	if out := request(AssignmentReportPath, encode(otherResult), &state, nil); out.Code != http.StatusServiceUnavailable || api.report != result {
		t.Fatal("central authority rejection became an acknowledged report")
	}
	api.expires = time.Now().UTC().Add(-time.Second)
	if out := request(AssignmentRecheckPath, encode(api.intent.Ref), &state, nil); out.Code != http.StatusServiceUnavailable {
		t.Fatal("authority exposed an expired permit")
	}
	api.batch = []AssignmentIntent{api.intent, api.intent}
	if out := request(AssignmentPullPath, []byte(`{}`), &state, nil); out.Code != http.StatusServiceUnavailable {
		t.Fatal("authority exposed a contradictory batch")
	}
}

func TestAssignmentClientChecksProjectedLeafOnEveryExchange(t *testing.T) {
	keys := newAssignmentTLSFixture(t)
	old := keys.issue(t, AssignmentIssuerURI, nil, x509.ExtKeyUsageClientAuth)
	renewed := keys.issue(t, AssignmentIssuerURI, nil, x509.ExtKeyUsageClientAuth)
	current := old
	client, err := NewAssignmentClient(assignmentTestInstallation, assignmentTestCluster, keys.roots,
		func() (tls.Certificate, error) { return current, nil })
	if err != nil {
		t.Fatal(err)
	}
	current = renewed
	pair, err := client.certificate()
	if err != nil || !pair.Leaf.Equal(renewed.Leaf) || pair.Leaf.Equal(old.Leaf) {
		t.Fatal("client did not pick up issuer cert-manager renewal")
	}
	for _, wrong := range []tls.Certificate{
		keys.issue(t, AssignmentIssuerURI, nil, x509.ExtKeyUsageServerAuth),
		keys.issue(t, AssignmentIssuerURI, nil, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth),
		keys.issue(t, AssignmentIssuerURI, []string{"unrelated.prt-openbao.svc"}, x509.ExtKeyUsageClientAuth),
		keys.issue(t, applicationpublish.PublisherClientURI, nil, x509.ExtKeyUsageClientAuth),
	} {
		current = wrong
		if _, err := client.Pull(t.Context()); !errors.Is(err, ErrInvalidAssignment) {
			t.Fatal("client dialed with a foreign issuer certificate")
		}
	}
}

type assignmentTLSFixture struct {
	ca     *x509.Certificate
	key    ed25519.PrivateKey
	roots  *x509.CertPool
	serial int64
}

func newAssignmentTLSFixture(t *testing.T) *assignmentTLSFixture {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, root, root, public, private)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return &assignmentTLSFixture{ca: parsed, key: private, roots: roots, serial: 1}
}

func (f *assignmentTLSFixture) issue(t *testing.T, peerURI string, dns []string, usage ...x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(peerURI)
	if err != nil {
		t.Fatal(err)
	}
	f.serial++
	now := time.Now()
	request := &x509.Certificate{SerialNumber: big.NewInt(f.serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		URIs: []*url.URL{uri}, DNSNames: dns, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage}
	raw, err := x509.CreateCertificate(rand.Reader, request, f.ca, public, f.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: private, Leaf: leaf}
}

func assignmentTLSHandshake(t *testing.T, keys *assignmentTLSFixture, server, caller tls.Certificate) (tls.ConnectionState, error) {
	t.Helper()
	clientSocket, serverSocket := net.Pipe()
	defer clientSocket.Close()
	defer serverSocket.Close()
	client := tls.Client(clientSocket, &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: applicationpublish.AuthorityDNS,
		Certificates: []tls.Certificate{caller}, RootCAs: keys.roots,
	})
	authority := tls.Server(serverSocket, &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: keys.roots,
	})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- authority.HandshakeContext(ctx) }()
	err := client.HandshakeContext(ctx)
	if err != nil {
		_ = clientSocket.Close()
	}
	serverErr := <-done
	return authority.ConnectionState(), errors.Join(err, serverErr)
}
