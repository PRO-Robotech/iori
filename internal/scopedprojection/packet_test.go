// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedprojection

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestProjectionAdmissionChecksRoleURIAndSPKIBeforeBody(t *testing.T) {
	const caller = "spiffe://site.test/guard-to-projection"
	key, otherKey := testKey(t), testKey(t)
	enrolled := projectionPeer(t, caller, 1, key)
	mismatched := projectionPeer(t, caller, 2, otherKey)
	otherRole := projectionPeer(t, "spiffe://site.test/effect", 3, key)
	handler := &handler{scope: scope{ScopeConfig: ScopeConfig{Openings: new(workloadobservation.ObservationOpeningVerifier)}},
		caller: caller, callerSPKI: sha256.Sum256(enrolled.RawSubjectPublicKeyInfo),
		timeout: time.Second, inflight: make(chan struct{}, 1)}
	for _, tc := range []struct {
		name   string
		peer   *x509.Certificate
		proto  int
		path   string
		bearer bool
		code   int
		read   bool
	}{
		{"enrolled caller reaches decoder", enrolled, 2, Path, false, http.StatusBadRequest, true},
		{"same URI different key", mismatched, 2, Path, false, http.StatusForbidden, false},
		{"same key different role", otherRole, 2, Path, false, http.StatusForbidden, false},
		{"missing verified TLS", nil, 2, Path, false, http.StatusForbidden, false},
		{"Authorization forbidden", enrolled, 2, Path, true, http.StatusForbidden, false},
		{"no HTTP/1 fallback", enrolled, 1, Path, false, http.StatusForbidden, false},
		{"no query", enrolled, 2, Path + "?ignored=1", false, http.StatusNotFound, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &recordedBody{Reader: strings.NewReader("{")}
			req := httptest.NewRequest(http.MethodPost, tc.path, body)
			req.ProtoMajor = tc.proto
			req.Header.Set("Content-Type", "application/json")
			if tc.peer != nil {
				req.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{tc.peer},
					VerifiedChains: [][]*x509.Certificate{{tc.peer}}}
			}
			if tc.bearer {
				req.Header.Set("Authorization", "Bearer supplied-credential")
			}
			got := httptest.NewRecorder()
			handler.ServeHTTP(got, req)
			if got.Code != tc.code || body.read != tc.read || strings.Contains(got.Body.String(), "supplied-credential") {
				t.Fatalf("unexpected admission: code=%d read=%v response=%s", got.Code, body.read, got.Body.String())
			}
		})
	}
}

func TestProjectionResultSeparatesAuthenticatedDenialFromEvidence(t *testing.T) {
	now := time.Now().UTC()
	measured := result{Decision: decisionDenied, MeasuredAt: now}
	deniedDigest, err := measured.digest()
	if err != nil {
		t.Fatal(err)
	}
	pair := vaultgrant.AppliedProjection{Revision: "12", Digest: "sha256:" + strings.Repeat("a", 64)}
	proof := workloadfederation.WorkloadProjection{Expected: pair, Applied: pair}
	witnesses := make([]workloadobservation.ObservationOutcome, 2*witnessesPerPhase)
	confirmed := result{Decision: decisionConfirmed, MeasuredAt: now, Projection: &proof, Witnesses: witnesses}
	positiveDigest, err := confirmed.digest()
	if err != nil || positiveDigest == deniedDigest {
		t.Fatalf("confirmed result was not distinguished from denial: %v", err)
	}
	changed := confirmed
	changed.Witnesses = slices.Clone(witnesses)
	changed.Witnesses[0].ResultDigest = pair.Digest
	if digest, err := changed.digest(); err != nil || digest == positiveDigest {
		t.Fatalf("witness evidence is not bound to the result: %v", err)
	}
	proof.Expected.Revision = "13"
	if _, err := confirmed.digest(); err == nil {
		t.Fatal("different revision with identical ACL digest produced positive evidence")
	}
	measured.Projection = &proof
	if _, err := measured.digest(); err == nil {
		t.Fatal("denial carried positive projection metadata")
	}

	for _, raw := range []string{
		`{"version":1,"proof":"proof","proof":"also","selector":"different","openings":{"projection":"","before":{"plan":{"after":"","before":"","material":""},"profile":"","fence":""},"after":{"plan":{"after":"","before":"","material":""},"profile":"","fence":""}}}`,
		`{"bearer":"added","openings":{"after":{"fence":"","plan":{"after":"","before":"","material":""},"profile":""},"before":{"fence":"","plan":{"after":"","before":"","material":""},"profile":""},"projection":""},"proof":"proof","selector":"selector","version":1}`,
	} {
		var packet request
		if jwsv1.DecodeCanonical([]byte(raw), &packet) {
			t.Fatal("request accepted a duplicate key or extra credential field")
		}
	}
}

type recordedBody struct {
	io.Reader
	read bool
}

func (r *recordedBody) Read(data []byte) (int, error) {
	r.read = true
	return r.Reader.Read(data)
}

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func projectionPeer(t *testing.T, uri string, serial int64, key ed25519.PrivateKey) *x509.Certificate {
	t.Helper()
	name, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "fixture"},
		URIs: []*url.URL{name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	bytes, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
