// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	runtimePrimaryID      = "oic-" + strings.Repeat("0", 16) + "1"
	runtimeRegistrationID = "oic-" + strings.Repeat("0", 16) + "2"
)

type runtimeCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

type runtimeFixture struct {
	t          *testing.T
	dir        string
	now        time.Time
	generation int
	roots      map[string]runtimeCA
}

func newRuntimeFixture(t *testing.T) *runtimeFixture {
	t.Helper()
	f := &runtimeFixture{t: t, dir: t.TempDir(), now: time.Now(), roots: make(map[string]runtimeCA)}
	for index, role := range []string{"backend", "kaname", "login", "iam"} {
		key := runtimeKey(t)
		issuer := &x509.Certificate{
			SerialNumber: big.NewInt(int64(index + 1)), NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(time.Hour),
			BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
		}
		issuer.Subject.CommonName = "synthetic-" + role
		der, err := x509.CreateCertificate(rand.Reader, issuer, issuer, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		f.roots[role] = runtimeCA{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	}
	return f
}

func runtimeKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (f *runtimeFixture) materials(firstSerial int64) map[string][]byte {
	f.t.Helper()
	raw := map[string][]byte{"primary.id": []byte(runtimePrimaryID), "registration.id": []byte(runtimeRegistrationID + "\n")}
	for role, root := range f.roots {
		raw[role+"-ca.crt"] = root.pem
	}
	for index, ca := range []string{"backend", "login", "iam"} {
		profile := gatewayIdentityProfiles[index]
		leaf := f.leaf(profile, firstSerial+int64(index))
		f.issue(raw, profile.file, leaf, ca, runtimeKey(f.t))
	}
	return raw
}

func (f *runtimeFixture) leaf(profile gatewayIdentityProfile, serial int64) *x509.Certificate {
	f.t.Helper()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(serial), NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{profile.usage},
	}
	if profile.usage == x509.ExtKeyUsageServerAuth {
		leaf.DNSNames = []string{profile.san}
	} else {
		uri, err := url.Parse(profile.san)
		if err != nil {
			f.t.Fatal(err)
		}
		leaf.URIs = []*url.URL{uri}
	}
	return leaf
}

func (f *runtimeFixture) issue(raw map[string][]byte, name string, leaf *x509.Certificate, ca string, key *ecdsa.PrivateKey) {
	f.t.Helper()
	parent := f.roots[ca]
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		f.t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		f.t.Fatal(err)
	}
	raw[name+".crt"] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	raw[name+".key"] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

func (f *runtimeFixture) publish(raw map[string][]byte) {
	f.t.Helper()
	f.generation++
	name := fmt.Sprintf("..2026_12_19_10_00_00.%d", f.generation)
	dir := filepath.Join(f.dir, name)
	if err := os.Mkdir(dir, 0755); err != nil {
		f.t.Fatal(err)
	}
	for file, data := range raw {
		if err := os.WriteFile(filepath.Join(dir, file), data, 0440); err != nil {
			f.t.Fatal(err)
		}
		link := filepath.Join(f.dir, file)
		if err := os.Symlink("..data/"+file, link); err != nil && !errors.Is(err, os.ErrExist) {
			f.t.Fatal(err)
		}
	}
	next := filepath.Join(f.dir, "..data_next")
	if err := os.Symlink(name, next); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Rename(next, filepath.Join(f.dir, "..data")); err != nil {
		f.t.Fatal(err)
	}
}

func (f *runtimeFixture) loadedMaterial() gatewayMaterial {
	f.t.Helper()
	material, err := loadGatewayMaterial(f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	return material
}

func runtimeCertificateRequest(ca runtimeCA) *tls.CertificateRequestInfo {
	return &tls.CertificateRequestInfo{
		Version: tls.VersionTLS13, SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		AcceptableCAs: [][]byte{ca.cert.RawSubject},
	}
}

func TestGatewayRuntimePinsAuthorityChannels(t *testing.T) {
	f := newRuntimeFixture(t)
	f.publish(f.materials(20))
	m := f.loadedMaterial()
	primary, catalog := m.kanameConfigs()
	if primary.Audience != "https://iori-api.prt-iori.svc.cluster.local" || primary.PortalClientID != runtimePrimaryID ||
		catalog.Audience != "https://kaname.prt-kaname.svc.cluster.local:9096" || catalog.PortalClientID != runtimeRegistrationID {
		t.Fatal("authority audiences or OAuth clients are crossed")
	}
	if primary.TLSConfig == catalog.TLSConfig || !primary.RequireDirectAudience || !catalog.RequireDirectAudience ||
		primary.Timeout != 3*time.Second || catalog.Timeout != 3*time.Second ||
		primary.IAMAddress != "kaname-internal.prt-kaname.svc.cluster.local:9091" || catalog.IAMAddress != primary.IAMAddress ||
		primary.IntrospectionURL != "https://kaname-internal.prt-kaname.svc.cluster.local:9097/internal/tokens/introspect" ||
		catalog.IntrospectionURL != primary.IntrospectionURL ||
		primary.Issuer != catalog.Audience || catalog.Issuer != catalog.Audience {
		t.Fatal("unexpected admission transport or isolation policy")
	}
	upstreams := m.upstreams()
	for backend, want := range map[Backend]string{
		Iori:    "https://iori-api.prt-iori.svc.cluster.local",
		Login:   "https://kaname-internal.prt-kaname.svc.cluster.local:9100",
		Issuer:  "https://kaname.prt-kaname.svc.cluster.local:9096",
		Catalog: "https://kaname.prt-kaname.svc.cluster.local:9098",
	} {
		u := upstreams[backend]
		if u.Origin != want || u.TLS.RootCAs == nil || (u.TLS.GetClientCertificate != nil) != (backend == Login) {
			t.Errorf("unexpected %s upstream", backend)
		}
	}
}

func TestGatewayRuntimeUsesRotatedServingAndClientLeaves(t *testing.T) {
	f := newRuntimeFixture(t)
	f.publish(f.materials(20))
	m := f.loadedMaterial()
	public := m.serverTLS()
	login := m.upstreams()[Login].TLS
	iam, _ := m.kanameConfigs()
	if !public.SessionTicketsDisabled || public.MinVersion < tls.VersionTLS12 {
		t.Fatal("unexpected public TLS profile")
	}
	for _, serial := range []int64{20, 30} {
		if serial == 30 {
			f.publish(f.materials(serial))
		}
		for _, test := range []struct {
			get  func() (*tls.Certificate, error)
			want int64
		}{
			{func() (*tls.Certificate, error) { return public.GetCertificate(nil) }, serial},
			{func() (*tls.Certificate, error) {
				return login.GetClientCertificate(runtimeCertificateRequest(f.roots["login"]))
			}, serial + 1},
			{func() (*tls.Certificate, error) {
				return iam.TLSConfig.GetClientCertificate(runtimeCertificateRequest(f.roots["iam"]))
			}, serial + 2},
		} {
			leaf, err := test.get()
			if err != nil || leaf.Leaf.SerialNumber.Int64() != test.want {
				t.Fatalf("TLS callback did not select rotated leaf %d: %v", test.want, err)
			}
		}
	}
	if cert, err := login.GetClientCertificate(runtimeCertificateRequest(f.roots["iam"])); err == nil || cert != nil {
		t.Fatal("login client presented a certificate to a TLS peer requesting the IAM client CA")
	}
}

func TestGatewayRuntimeCompletesTLSHandshakesInMemory(t *testing.T) {
	f := newRuntimeFixture(t)
	files := f.materials(20)
	f.publish(files)
	m := f.loadedMaterial()

	public := runtimeHandshake(t, m.serverTLS(), &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: gatewayTLSName, RootCAs: m.trust.backend,
	})
	if len(public.VerifiedChains) != 1 || public.PeerCertificates[0].SerialNumber.Int64() != 20 {
		t.Fatal("gateway serving leaf did not verify")
	}

	profile := gatewayIdentityProfile{san: kanameInternalHost, usage: x509.ExtKeyUsageServerAuth}
	f.issue(files, "kaname-listener", f.leaf(profile, 40), "kaname", runtimeKey(t))
	kanameLeaf, err := tls.X509KeyPair(files["kaname-listener.crt"], files["kaname-listener.key"])
	if err != nil {
		t.Fatal(err)
	}
	kaname := &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{kanameLeaf},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: m.trust.login, SessionTicketsDisabled: true,
	}
	_ = runtimeHandshake(t, kaname, m.upstreams()[Login].TLS)
}

func runtimeHandshake(t *testing.T, server, client *tls.Config) tls.ConnectionState {
	t.Helper()
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	s, c := tls.Server(left, server), tls.Client(right, client)
	done := make(chan error, 1)
	go func() { done <- s.HandshakeContext(ctx) }()
	clientErr := c.HandshakeContext(ctx)
	if serverErr := <-done; serverErr != nil || clientErr != nil {
		t.Fatalf("TLS handshake failed: server %v, client %v", serverErr, clientErr)
	}
	return c.ConnectionState()
}

func TestGatewayRuntimeFailsClosedOnInvalidRotation(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*runtimeFixture, map[string][]byte)
	}{
		{"lost key", func(_ *runtimeFixture, files map[string][]byte) { delete(files, "login.key") }},
		{"mismatched key", func(_ *runtimeFixture, files map[string][]byte) { files["login.key"] = files["iam.key"] }},
		{"wrong CA", func(f *runtimeFixture, files map[string][]byte) {
			f.issue(files, "login", f.leaf(gatewayIdentityProfiles[loginIdentity], 40), "iam", runtimeKey(f.t))
		}},
		{"wrong EKU", func(f *runtimeFixture, files map[string][]byte) {
			leaf := f.leaf(gatewayIdentityProfiles[loginIdentity], 40)
			leaf.ExtKeyUsage = append(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
			f.issue(files, "login", leaf, "login", runtimeKey(f.t))
		}},
		{"wrong SPIFFE ID", func(f *runtimeFixture, files map[string][]byte) {
			f.issue(files, "login", f.leaf(gatewayIdentityProfiles[iamIdentity], 40), "login", runtimeKey(f.t))
		}},
		{"additional server SAN", func(f *runtimeFixture, files map[string][]byte) {
			leaf := f.leaf(gatewayIdentityProfiles[serverIdentity], 40)
			leaf.DNSNames = append(leaf.DNSNames, "example.test")
			f.issue(files, "server", leaf, "backend", runtimeKey(f.t))
		}},
		{"expired leaf", func(f *runtimeFixture, files map[string][]byte) {
			leaf := f.leaf(gatewayIdentityProfiles[serverIdentity], 40)
			leaf.NotBefore, leaf.NotAfter = f.now.Add(-2*time.Hour), f.now.Add(-time.Hour)
			f.issue(files, "server", leaf, "backend", runtimeKey(f.t))
		}},
		{"reused key", func(f *runtimeFixture, files map[string][]byte) {
			key := runtimeKey(f.t)
			f.issue(files, "login", f.leaf(gatewayIdentityProfiles[loginIdentity], 40), "login", key)
			f.issue(files, "iam", f.leaf(gatewayIdentityProfiles[iamIdentity], 41), "iam", key)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRuntimeFixture(t)
			f.publish(f.materials(20))
			m := f.loadedMaterial()
			var ready atomic.Bool
			ready.Store(true)
			probes := gatewayHealth(&ready, m)
			assertGatewayProbe(t, probes, "/readyz", http.StatusOK)

			next := f.materials(30)
			test.edit(f, next)
			f.publish(next)
			if cert, err := m.serverTLS().GetCertificate(nil); err == nil || cert != nil {
				t.Fatal("invalid projection still provided a TLS certificate")
			}
			assertGatewayProbe(t, probes, "/readyz", http.StatusServiceUnavailable)
			assertGatewayProbe(t, probes, "/livez", http.StatusOK)

			f.publish(f.materials(50))
			assertGatewayProbe(t, probes, "/readyz", http.StatusOK)
			ready.Store(false)
			assertGatewayProbe(t, probes, "/readyz", http.StatusServiceUnavailable)
			assertGatewayProbe(t, probes, "/readyz?unexpected=true", http.StatusNotFound)
		})
	}
}

func assertGatewayProbe(t *testing.T, server http.Handler, path string, status int) {
	t.Helper()
	w := httptest.NewRecorder()
	server.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || w.Body.Len() != 0 {
		t.Fatalf("probe %s returned HTTP %d with %d body bytes", path, w.Code, w.Body.Len())
	}
}

func TestGatewayRuntimeWaitsOnlyForMissingOAuthClientIDs(t *testing.T) {
	t.Run("published after startup", func(t *testing.T) {
		f := newRuntimeFixture(t)
		before := f.materials(20)
		delete(before, "registration.id")
		f.publish(before)
		if _, err := loadGatewayMaterial(f.dir); !errors.Is(err, gatewayClientsPending) {
			t.Fatalf("missing client ID returned %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := awaitGatewayMaterial(ctx, f.dir)
			done <- err
		}()
		f.publish(f.materials(30))
		if err := <-done; err != nil {
			t.Fatalf("startup did not accept the newly published ID: %v", err)
		}
	})
	for _, test := range []struct {
		name string
		edit func(map[string][]byte)
	}{
		{"missing CA", func(files map[string][]byte) { delete(files, "login-ca.crt") }},
		{"missing leaf", func(files map[string][]byte) { delete(files, "server.crt") }},
		{"invalid ID while other is missing", func(files map[string][]byte) {
			delete(files, "registration.id")
			files["primary.id"] = []byte("synthetic invalid client identifier")
		}},
		{"duplicated IDs", func(files map[string][]byte) { files["registration.id"] = files["primary.id"] }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newRuntimeFixture(t)
			raw := f.materials(20)
			test.edit(raw)
			f.publish(raw)
			if _, err := loadGatewayMaterial(f.dir); err == nil || errors.Is(err, gatewayClientsPending) ||
				strings.Contains(err.Error(), "synthetic invalid client identifier") {
				t.Fatalf("invalid material was accepted, treated as pending, or disclosed: %v", err)
			}
		})
	}
}

func TestGatewayRuntimeRejectsUnsafeProjectedFiles(t *testing.T) {
	for _, test := range []string{"world-readable key", "symlink inside generation", "CA is a leaf"} {
		t.Run(test, func(t *testing.T) {
			f := newRuntimeFixture(t)
			files := f.materials(20)
			if test == "CA is a leaf" {
				files["kaname-ca.crt"] = files["server.crt"]
			}
			f.publish(files)
			key := filepath.Join(f.dir, "server.key")
			switch test {
			case "world-readable key":
				if err := os.Chmod(key, 0444); err != nil {
					t.Fatal(err)
				}
			case "symlink inside generation":
				dir, err := os.Readlink(filepath.Join(f.dir, "..data"))
				if err != nil {
					t.Fatal(err)
				}
				key = filepath.Join(f.dir, dir, "server.key")
				if err := os.Rename(key, key+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("server.key.old", key); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := loadGatewayMaterial(f.dir); err == nil || errors.Is(err, gatewayClientsPending) {
				t.Fatalf("unsafe projected files accepted: %v", err)
			}
		})
	}
}
