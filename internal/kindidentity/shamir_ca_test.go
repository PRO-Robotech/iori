// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOpenBaoCARootsAcceptsOnlyCurrentCACertificates(t *testing.T) {
	now := time.Now()
	ca := fixtureOpenBaoCA(t, now, true)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("sample")})
	badBlock := []byte("-----BEGIN CERTIFICATE-----\ninvalid PEM\n")
	for _, tc := range []struct {
		name   string
		bundle []byte
		time   time.Time
		valid  bool
	}{
		{"CA", ca, now, true},
		{"bundle", bytes.Join([][]byte{ca, ca}, nil), now, true},
		{"no certificate", nil, now, false},
		{"non-CA certificate", fixtureOpenBaoCA(t, now, false), now, false},
		{"expired certificate", ca, now.Add(2 * time.Hour), false},
		{"extra key", bytes.Join([][]byte{ca, key}, nil), now, false},
		{"invalid block preceding a certificate", bytes.Join([][]byte{badBlock, key, ca}, nil), now, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roots, err := openBaoCARoots(tc.bundle, tc.time)
			if (err == nil && roots != nil) != tc.valid {
				t.Fatal("unexpected TLS CA validation result")
			}
		})
	}
}

func TestApplicationPublisherPublicTrustAcceptsOnlyP256PKIX(t *testing.T) {
	namespace, release, path := publicTrustTarget("application-publisher-public")
	if namespace != "prt-oci-publish" || release != "bao-certificates" ||
		path != "/api/v1/namespaces/prt-oci-publish/configmaps/application-publisher-public" {
		t.Fatal("unexpected application publisher key destination")
	}
	private := kindPKITestKey(t)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if !validApplicationPublisherPublicPEM(key) {
		t.Fatal("refused the expected signing public key")
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384DER, err := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{
		"",
		key + key,
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p384DER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: privateDER})),
		key + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})),
	} {
		if validApplicationPublisherPublicPEM(wrong) {
			t.Fatal("accepted an unexpected public key format")
		}
	}
}

func TestOpenBaoCAPublication(t *testing.T) {
	ca := fixtureOpenBaoCA(t, time.Now(), true)
	for _, tc := range []struct {
		name      string
		configure func(*publishedConfigMap)
		mutate    func(*publishedConfigMap)
		loseReply bool
		wantPatch bool
		wantError string
	}{
		{name: "reserve and publish", wantPatch: true},
		{name: "lost patch acknowledgment", loseReply: true, wantPatch: true},
		{name: "same publication", configure: func(cm *publishedConfigMap) {
			cm.Immutable = true
			cm.Data = map[string]string{"ca.crt": string(ca)}
		}},
		{name: "foreign publication", configure: func(cm *publishedConfigMap) {
			cm.Immutable = true
			cm.Data = map[string]string{"ca.crt": "foreign"}
		}, wantError: "different publication"},
		{name: "foreign owner", configure: func(cm *publishedConfigMap) {
			cm.Metadata.Labels["app.kubernetes.io/managed-by"] = "foreign"
		}, wantError: "unexpected owner or type"},
		{name: "changed UID", mutate: func(cm *publishedConfigMap) {
			cm.Metadata.UID = "foreign"
		}, wantPatch: true, wantError: "could not confirm"},
		{name: "unchanged version", mutate: func(cm *publishedConfigMap) {
			cm.Metadata.ResourceVersion = "1"
		}, wantPatch: true, wantError: "could not confirm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cm := publishedConfigMap{
				Kind: "ConfigMap", APIVersion: "v1",
				Metadata: configMetadata{
					Name: "openbao-ca", Namespace: openBaoNamespace, UID: "fixture-ca-uid", ResourceVersion: "1",
					Labels: map[string]string{"app.kubernetes.io/managed-by": "Helm"},
					Annotations: map[string]string{"meta.helm.sh/release-name": "openbao-materials",
						"meta.helm.sh/release-namespace": openBaoNamespace},
				},
			}
			if tc.configure != nil {
				tc.configure(&cm)
			}
			var mu sync.Mutex
			patches := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.URL.Path != openBaoCAPath || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture" {
					t.Error("unexpected CA publication destination or identity")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				switch r.Method {
				case http.MethodGet:
					writeBaoFixtureJSON(w, cm)
				case http.MethodPatch:
					patches++
					var patch publishedConfigMap
					if r.Header.Get("Content-Type") != "application/merge-patch+json" || json.NewDecoder(r.Body).Decode(&patch) != nil ||
						patch.Metadata.UID != cm.Metadata.UID || patch.Metadata.ResourceVersion != cm.Metadata.ResourceVersion ||
						!patch.Immutable || len(patch.Data) != 1 || patch.Data["ca.crt"] != string(ca) || len(patch.BinaryData) != 0 {
						t.Error("publication patch must use the observed UID and version with only the public CA")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					cm.Immutable, cm.Data, cm.Metadata.ResourceVersion = true, patch.Data, "2"
					if tc.mutate != nil {
						tc.mutate(&cm)
					}
					if tc.loseReply {
						f := shamirFixture{t: t}
						f.dropResponse(w)
						return
					}
					writeBaoFixtureJSON(w, cm)
				default:
					t.Error("unexpected operation for CA publication")
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			t.Cleanup(server.Close)
			origin, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal("could not parse the test Kubernetes origin")
			}
			api := kubernetesAPI{client: server.Client(), origin: *origin, token: "fixture"}
			err = api.publishOpenBaoCA(t.Context(), ca)
			if tc.wantError == "" && err != nil || tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError)) {
				t.Fatalf("unexpected CA publication result: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if patches > 1 || (patches == 1) != tc.wantPatch {
				t.Fatalf("unexpected number of publication patches: %d", patches)
			}
		})
	}
}

func fixtureOpenBaoCA(t *testing.T, now time.Time, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("could not generate the test certificate key")
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Shamir fixture"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal("could not generate the test certificate")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
