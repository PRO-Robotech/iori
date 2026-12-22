// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func rotationRoot(t *testing.T, name string, serial int64, at time.Time) tls.Certificate {
	t.Helper()
	ca := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(3 * time.Hour)}
	return testCertificate(t, ca, ca, nil)
}

func rotationBundle(certs ...tls.Certificate) []byte {
	var raw []byte
	for _, cert := range certs {
		raw = append(raw, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Leaf.Raw})...)
	}
	return raw
}

func rotationPlan(old, next tls.Certificate, start time.Time) systemCARotation {
	pin := func(c tls.Certificate) string { return fmt.Sprintf("%x", sha256.Sum256(c.Leaf.Raw)) }
	return systemCARotation{From: start, Until: start.Add(5 * time.Minute), Previous: pin(old), Next: pin(next)}
}

func rotationJSON(t *testing.T, p systemCARotation) string {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSystemRootsRequireIndependentRotationAndRespectCutover(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	old, next := rotationRoot(t, "system", 1, start), rotationRoot(t, "system", 2, start)
	foreign := rotationRoot(t, "project", 3, start)
	other := rotationRoot(t, "system", 4, start)
	both := rotationBundle(old, next)
	if _, err := SystemRoots(both, start); err == nil {
		t.Fatal("accepted two roots without a schedule")
	}
	plan := rotationPlan(old, next, start)
	t.Setenv(systemCARotationEnv, rotationJSON(t, plan))
	check := func(name string, at time.Time, raw []byte, want ...tls.Certificate) {
		t.Helper()
		roots, err := SystemRoots(raw, at)
		if len(want) == 0 {
			if err == nil || roots != nil {
				t.Fatalf("%s: trusted invalid projection", name)
			}
			return
		}
		pool := x509.NewCertPool()
		for _, c := range want {
			pool.AddCert(c.Leaf)
		}
		if err != nil || roots == nil || !roots.Equal(pool) {
			t.Fatalf("%s: wrong active system roots: %v", name, err)
		}
	}
	before := start.Add(-time.Nanosecond)
	check("before", before, both, old)
	check("early new key", before, rotationBundle(next))
	check("first instant", start, both, old, next)
	check("reordered", plan.Until.Add(-time.Nanosecond), rotationBundle(next, old), old, next)
	check("old projection during propagation", start, rotationBundle(old), old)
	check("cutoff", plan.Until, both, next)
	check("old only after cutoff", plan.Until, rotationBundle(old))
	check("new only after cutoff", plan.Until, rotationBundle(next), next)
	check("unlisted root", start, rotationBundle(other))
	check("unlisted replacement", start, rotationBundle(old, other))
	check("duplicate", start, rotationBundle(old, old))
	check("excess", start, rotationBundle(old, next, other))
	check("garbage prefix", start, append([]byte("ignored\n"), both...))
	check("garbage suffix", start, append(both, []byte("ignored")...))
	t.Setenv(systemCARotationEnv, rotationJSON(t, rotationPlan(old, foreign, start)))
	check("different issuer DN", start, rotationBundle(old, foreign))
}

func TestSystemCAExcludesIntermediateEvenWhenPeerSendsIt(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	root := rotationRoot(t, "system", 1, now)
	sub := testCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "other issuer"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: root.Leaf.NotBefore, NotAfter: root.Leaf.NotAfter,
	}, root.Leaf, root.PrivateKey)
	issued := testCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: root.Leaf.NotBefore, NotAfter: root.Leaf.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, sub.Leaf, sub.PrivateKey)
	roots, err := SystemRoots(rotationBundle(root), now)
	if err != nil {
		t.Fatal(err)
	}
	options := x509.VerifyOptions{CurrentTime: now, Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool()}
	options.Roots.AddCert(root.Leaf)
	options.Intermediates.AddCert(sub.Leaf)
	if _, err := issued.Leaf.Verify(options); err != nil {
		t.Fatalf("invalid fixture chain: %v", err)
	}
	options.Roots = roots.Clone()
	if _, err := issued.Leaf.Verify(options); err == nil {
		t.Fatal("trusted a leaf issued by an intermediate")
	}
}

func TestSystemCAPlanInvalidCannotSelectNormalMode(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	old, next := rotationRoot(t, "system", 1, start), rotationRoot(t, "system", 2, start)
	plan := rotationPlan(old, next, start)
	valid := rotationJSON(t, plan)
	for name, raw := range map[string]string{
		"empty": "", "null": "null", "duplicate": "{\"from\":null," + valid[1:],
		"extra":        "{\"extra\":true," + valid[1:],
		"malformed":    strings.Replace(valid, plan.Previous, "wrong", 1),
		"noncanonical": strings.Replace(valid, plan.Next, strings.ToUpper(plan.Next), 1),
		"unchanged":    strings.Replace(valid, plan.Next, plan.Previous, 1),
		"inverted":     strings.Replace(valid, plan.Until.Format(time.RFC3339), plan.From.Add(-time.Second).Format(time.RFC3339), 1),
		"unbounded":    strings.Replace(valid, plan.Until.Format(time.RFC3339), plan.From.Add(maxSystemCAOverlap+time.Second).Format(time.RFC3339), 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(systemCARotationEnv, raw)
			if _, err := SystemRoots(rotationBundle(old), start); err == nil {
				t.Fatal("invalid schedule silently disabled")
			}
		})
	}
}

func TestSystemChainCutoffOnReusedTLSConnection(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	old, next := rotationRoot(t, "system", 1, start), rotationRoot(t, "system", 2, start)
	plan := rotationPlan(old, next, start)
	t.Setenv(systemCARotationEnv, rotationJSON(t, plan))
	roots, err := SystemRoots(rotationBundle(old, next), start)
	if err != nil {
		t.Fatal(err)
	}
	leaf := func(ca tls.Certificate, usage x509.ExtKeyUsage) tls.Certificate {
		return testCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(int64(10 + usage)),
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{usage}, NotBefore: ca.Leaf.NotBefore, NotAfter: ca.Leaf.NotAfter}, ca.Leaf, ca.PrivateKey)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at := start
		if r.URL.Path == "/cutoff" {
			at = plan.Until
		}
		w.Header().Set("Connection-ID", r.RemoteAddr)
		if !SystemChainAt(*r.TLS, at) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		want := r.TLS.PeerCertificates[0].NotAfter
		if r.TLS.VerifiedChains[0][1].Equal(old.Leaf) {
			want = plan.Until
		}
		if expiry := SystemChainDeadline(*r.TLS, at); !expiry.Equal(want) {
			t.Errorf("channel expires at %s, want %s", expiry, want)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		Certificates: []tls.Certificate{leaf(next, x509.ExtKeyUsageServerAuth)}}
	server.StartTLS()
	defer server.Close()
	for i, ca := range []tls.Certificate{old, next} {
		transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{leaf(ca, x509.ExtKeyUsageClientAuth)}}}
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		defer client.CloseIdleConnections()
		var conn string
		for _, path := range []string{"/start", "/cutoff"} {
			resp, err := client.Get(server.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			id := resp.Header.Get("Connection-ID")
			if id == "" || (conn != "" && conn != id) {
				t.Fatal("connection was not reused")
			}
			conn = id
			want := http.StatusNoContent
			if i == 0 && path == "/cutoff" {
				want = http.StatusForbidden
			}
			if resp.StatusCode != want {
				t.Fatalf("root %d %s got %d want %d", i, path, resp.StatusCode, want)
			}
		}
	}
}
