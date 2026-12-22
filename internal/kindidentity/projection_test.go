// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func bootstrapTestLeaf(t *testing.T, key *ecdsa.PrivateKey, now time.Time, edit func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: OpenBaoServerName},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(2160*time.Hour - time.Minute),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"openbao", "openbao.prt-openbao.svc", "openbao.prt-openbao.svc.cluster.local"},
	}
	if edit != nil {
		edit(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestOpenBaoBootstrapReadsOnlyBoundPublicCertificates(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key := kindPKITestKey(t)
	for _, tc := range []struct {
		name string
		edit func(*x509.Certificate)
	}{
		{"current", nil},
		{"issuer", func(c *x509.Certificate) { c.IsCA = true; c.KeyUsage |= x509.KeyUsageCertSign }},
		{"other CN", func(c *x509.Certificate) { c.Subject.CommonName = "other" }},
		{"additional organization", func(c *x509.Certificate) { c.Subject.Organization = []string{"other"} }},
		{"missing DNS", func(c *x509.Certificate) { c.DNSNames = c.DNSNames[1:] }},
		{"extra DNS", func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "other") }},
		{"additional IP", func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)} }},
		{"extra email", func(c *x509.Certificate) { c.EmailAddresses = []string{"x@example.test"} }},
		{"invalid usage", func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageKeyEncipherment }},
		{"no usage restriction", func(c *x509.Certificate) { c.ExtKeyUsage = nil }},
		{"client", func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) }},
		{"expired", func(c *x509.Certificate) { c.NotAfter = now }},
		{"future", func(c *x509.Certificate) { c.NotBefore = now.Add(time.Second) }},
		{"too long", func(c *x509.Certificate) { c.NotAfter = c.NotAfter.Add(time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := bootstrapTestLeaf(t, key, now, tc.edit)
			actual, err := OpenBaoBootstrapCertificate([]byte(kindPKIPublicPEM(cert)), now)
			if tc.edit == nil && (err != nil || !cert.Equal(actual)) || tc.edit != nil && err == nil {
				t.Fatalf("unexpected bootstrap profile decision: %v", err)
			}
		})
	}
	leaf := bootstrapTestLeaf(t, key, now, nil)
	raw := kindPKIPublicPEM(leaf)
	leaf.Raw[len(leaf.Raw)-1] ^= 1
	for _, bad := range []string{"", raw + raw, "ignored preamble\n" + raw, raw + "padding", kindPKIPublicPEM(leaf)} {
		if _, err := OpenBaoBootstrapCertificate([]byte(bad), now); err == nil {
			t.Fatal("invalid bootstrap signature or PEM accepted")
		}
	}
	if _, err := openBaoCARoots([]byte(raw), now); err == nil {
		t.Fatal("a bootstrap leaf entered the CA-only path")
	}
}

func TestUnifiedOpenBaoReadsOnlyTheCurrentBootstrapCertificate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key := kindPKITestKey(t)
	leaf := bootstrapTestLeaf(t, key, now, nil)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: leaf.Subject, DNSNames: leaf.DNSNames}, key)
	if err != nil {
		t.Fatal(err)
	}
	const reqPath = "/apis/cert-manager.io/v1/namespaces/prt-openbao/certificaterequests/tls-openbao-bootstrap-server-2"
	const saPath = "/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager"
	for _, fault := range []string{"", "normalized durations", "wrong duration", "wrong owner", "wrong Secret", "CA", "key reuse", "stale readiness", "in flight", "extra usage", "missing DNS", "foreign issuer", "issuer SA recreated", "wrong request parent", "stale revision", "unapproved", "other projected leaf", "other request key", "extra chain", "rotation during readback"} {
		t.Run(fault, func(t *testing.T) {
			uid := publicationFixtureUID(1)
			issuer := map[string]string{"group": "cert-manager.io", "kind": "Issuer", "name": "iori-kind-selfsigned"}
			annotations := map[string]string{releaseOwner: "openbao", "meta.helm.sh/release-namespace": openBaoNamespace}
			priv := map[string]any{"algorithm": "ECDSA", "size": 256, "encoding": "PKCS8", "rotationPolicy": "Always"}
			spec := map[string]any{"commonName": OpenBaoServerName, "secretName": "openbao-tls", "dnsNames": leaf.DNSNames,
				"privateKey": priv, "issuerRef": issuer, "usages": []string{"server auth", "digital signature"}, "duration": "2160h", "renewBefore": "360h"}
			ready := map[string]any{"type": "Ready", "status": "True", "observedGeneration": 3}
			status := map[string]any{"revision": 2, "notBefore": leaf.NotBefore, "notAfter": leaf.NotAfter, "conditions": []any{ready}}
			cert := map[string]any{"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "metadata": map[string]any{
				"namespace": openBaoNamespace, "name": bootstrapCertificateName, "uid": uid, "generation": 3, "resourceVersion": "21",
				"annotations": annotations, "labels": map[string]string{"app.kubernetes.io/managed-by": "Helm"}}, "spec": spec, "status": status}
			owner := map[string]any{"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "name": bootstrapCertificateName, "uid": uid, "controller": true}
			requestMeta := map[string]string{"cert-manager.io/certificate-name": bootstrapCertificateName, "cert-manager.io/certificate-revision": "2"}
			writer := publicationTestWriterUID
			requestSpec := map[string]any{"issuerRef": issuer, "username": "system:serviceaccount:prt-cert-manager:cert-manager", "uid": writer,
				"request": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})}
			response := map[string]any{"certificate": []byte(kindPKIPublicPEM(leaf)), "conditions": []any{
				map[string]string{"type": "Approved", "status": "True"}, map[string]string{"type": "Ready", "status": "True", "reason": "Issued"}}}
			reqMeta := map[string]any{"namespace": openBaoNamespace, "name": bootstrapCertificateName + "-2", "uid": publicationFixtureUID(2),
				"resourceVersion": "50", "annotations": requestMeta, "ownerReferences": []any{owner}}
			req := map[string]any{"apiVersion": "cert-manager.io/v1", "kind": "CertificateRequest", "metadata": reqMeta, "spec": requestSpec, "status": response}
			mounted := leaf
			switch fault {
			case "normalized durations":
				spec["duration"], spec["renewBefore"] = "2160h0m0s", "360h0m0s"
			case "wrong duration":
				spec["duration"] = "2161h"
			case "wrong owner":
				annotations[releaseOwner] = "another"
			case "wrong Secret":
				spec["secretName"] = "other"
			case "CA":
				spec["isCA"] = true
			case "key reuse":
				priv["rotationPolicy"] = "Never"
			case "stale readiness":
				ready["observedGeneration"] = 2
			case "in flight":
				status["conditions"] = []any{ready, map[string]string{"type": "Issuing", "status": "True"}}
			case "extra usage":
				spec["usages"] = []string{"server auth", "digital signature", "client auth"}
			case "missing DNS":
				spec["dnsNames"] = leaf.DNSNames[1:]
			case "foreign issuer":
				issuer["name"] = "iori-kind-openbao-ca"
			case "issuer SA recreated":
				writer = publicationFixtureUID(31)
			case "wrong request parent":
				owner["uid"] = publicationFixtureUID(3)
			case "stale revision":
				requestMeta["cert-manager.io/certificate-revision"] = "1"
			case "unapproved":
				response["conditions"] = []any{map[string]string{"type": "Ready", "status": "True", "reason": "Issued"}}
			case "other projected leaf":
				mounted = bootstrapTestLeaf(t, key, now, func(c *x509.Certificate) { c.SerialNumber = big.NewInt(88) })
			case "other request key":
				response["certificate"] = []byte(kindPKIPublicPEM(bootstrapTestLeaf(t, kindPKITestKey(t), now, nil)))
			case "extra chain":
				response["certificate"] = []byte(kindPKIPublicPEM(leaf) + kindPKIPublicPEM(leaf))
			}
			var reads atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RawQuery != "" {
					t.Error("unexpected write or query")
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case bootstrapCertificatePath:
					_ = json.NewEncoder(w).Encode(cert)
				case saPath:
					_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]string{
						"name": "cert-manager", "namespace": "prt-cert-manager", "uid": writer, "resourceVersion": "77"}})
				case reqPath:
					if reads.Add(1) > 1 && fault == "rotation during readback" {
						reqMeta["resourceVersion"] = "51"
					}
					_ = json.NewEncoder(w).Encode(req)
				default:
					t.Errorf("unexpected Kubernetes request %v", r.URL)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			origin, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			api := kubernetesAPI{client: server.Client(), origin: *origin}
			path := filepath.Join(t.TempDir(), bootstrapPublicFile)
			if err := os.WriteFile(path, []byte(kindPKIPublicPEM(mounted)), 0600); err != nil {
				t.Fatal(err)
			}
			pin, proof, err := api.currentBootstrapPin(t.Context(), path, now)
			if err != nil && pin != nil {
				t.Fatal("an unconfirmed issuance left a usable pin")
			}
			if err == nil {
				if !mounted.Equal(pin) {
					t.Fatal("trusted a different leaf")
				}

				err = proof.confirm(t.Context(), &api)
			}
			if (err == nil) != (fault == "" || fault == "normalized durations") {
				t.Fatalf("unexpected bootstrap readback result: %v", err)
			}
		})
	}
}

func TestBootstrapListenerPinsBeforeFirstWriteAndAcceptsOnlyCommissionedServingChain(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	pinKey, rootKey, issuerKey, workingKey := kindPKITestKey(t), kindPKITestKey(t), kindPKITestKey(t), kindPKITestKey(t)
	pin := bootstrapTestLeaf(t, pinKey, now, nil)
	other := bootstrapTestLeaf(t, pinKey, now, func(c *x509.Certificate) { c.SerialNumber = big.NewInt(77) })
	root := kindPKITestCA(t, kindPKIRootName, 1, 1, now, kindPKIRootTTL, rootKey, nil, rootKey)
	issuer := kindPKITestCA(t, "Iori Kind openbao-server CA", 2, 0, now, kindPKICATTL, issuerKey, root, rootKey)
	template := &x509.Certificate{SerialNumber: big.NewInt(8), DNSNames: bootstrapDNS, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &workingKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := tls.Certificate{Certificate: [][]byte{pin.Raw}, PrivateKey: pinKey}
	working := tls.Certificate{Certificate: [][]byte{der, issuer.Raw}, PrivateKey: workingKey}
	if _, err := openBootstrapListener(OpenBaoBootstrapOrigin, pin, kindPKIPublicPEM(issuer)); err == nil {
		t.Fatal("accepted serving trust on the local unseal endpoint")
	}
	if _, err := openBootstrapListener(platformLoginOrigin, pin, kindPKIPublicPEM(root)); err == nil {
		t.Fatal("accepted root instead of the commissioned serving issuer")
	}
	if _, err := openBootstrapListener(platformLoginOrigin, nil, ""); err == nil {
		t.Fatal("allowed an empty bootstrap trust set")
	}
	for _, tc := range []struct {
		name                       string
		pair                       tls.Certificate
		allowPin, commissioned, ok bool
	}{
		{"cold start", bootstrap, true, false, true},
		{"different certificate with same names and key", tls.Certificate{Certificate: [][]byte{other.Raw}, PrivateKey: pinKey}, true, false, false},
		{"working before commissioning", working, true, false, false},
		{"working after commissioning", working, true, true, true},
		{"working after cert-manager SA replacement", working, false, true, true},
		{"unconfirmed bootstrap rejected after cert-manager SA replacement", bootstrap, false, true, false},
		{"recovery after commissioning", bootstrap, true, true, true},
		{"extra certificate", tls.Certificate{Certificate: [][]byte{pin.Raw, issuer.Raw}, PrivateKey: pinKey}, true, true, false},
		{"different leaf after commissioning", tls.Certificate{Certificate: [][]byte{other.Raw}, PrivateKey: pinKey}, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writes.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			s.Config.ErrorLog = log.New(io.Discard, "", 0)
			s.TLS = &tls.Config{Certificates: []tls.Certificate{tc.pair}, MinVersion: tls.VersionTLS12}
			s.StartTLS()
			defer s.Close()
			installed := ""
			if tc.commissioned {
				installed = kindPKIPublicPEM(issuer)
			}
			var verified *x509.Certificate
			if tc.allowPin {
				verified = pin
			}
			client, err := openBootstrapListener(platformLoginOrigin, verified, installed)
			if err != nil {
				t.Fatal(err)
			}
			defer client.http.CloseIdleConnections()
			client.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, s.Listener.Addr().String())
			}
			err = client.call(t.Context(), http.MethodPut, "sys/init", "", []byte("{}"), nil)
			if (err == nil) != tc.ok || tc.ok && writes.Load() != 1 || !tc.ok && writes.Load() != 0 {
				t.Fatalf("TLS result %v, HTTP calls %d", err, writes.Load())
			}
		})
	}
}

func TestLocalOpenBaoStartupRejectsRotationBetweenHandshakeAndWatcher(t *testing.T) {
	for _, reload := range []bool{false, true} {
		name := "stale listener"
		if reload {
			name = "listener catches up"
		}
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			firstKey, nextKey := kindPKITestKey(t), kindPKITestKey(t)
			old := bootstrapTestLeaf(t, firstKey, now, nil)
			next := bootstrapTestLeaf(t, nextKey, now, nil)
			pinPath := filepath.Join(t.TempDir(), "tls.crt")
			if err := os.WriteFile(pinPath, []byte(kindPKIPublicPEM(old)), 0600); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			var active atomic.Pointer[tls.Certificate]
			active.Store(&tls.Certificate{Certificate: [][]byte{old.Raw}, PrivateKey: firstKey})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/sys/seal-status" || r.Header.Get("X-Vault-Token") != "" {
					t.Error("unexpected operation while the local bootstrap pin was being checked")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if calls.Add(1) == 1 {
					if err := os.WriteFile(pinPath, []byte(kindPKIPublicPEM(next)), 0600); err != nil {
						t.Error(err)
					}
					if reload {
						active.Store(&tls.Certificate{Certificate: [][]byte{next.Raw}, PrivateKey: nextKey})
					}
				}
				_ = json.NewEncoder(w).Encode(baoStatus{Type: "shamir", Sealed: true})
			}))
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return active.Load(), nil }}
			server.StartTLS()
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2200*time.Millisecond)
			defer cancel()
			err := postStartWithProjection(ctx, server.URL, pinPath, t.TempDir())
			if reload && (err != nil || calls.Load() != 2) || !reload && (err == nil || calls.Load() != 1) {
				t.Fatalf("local pin decision %v with %d status requests", err, calls.Load())
			}
		})
	}
}
