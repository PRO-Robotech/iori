//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestCNPGKindWriterFenceUsesTheInstalledAPIServerEpoch(t *testing.T) {
	const uid = "13651b25-4f9a-4735-bfd2-c5bd0e12e561"
	const replacement = "13651b25-4f9a-4735-bfd2-c5bd0e12e562"
	for _, fail := range []string{"", "wrong kube pin", "mutable caller", "foreign node", "invalid cut", "replaced epoch"} {
		t.Run(fail, func(t *testing.T) {
			var serverPin [sha256.Size]byte
			var origin string
			var reads atomic.Int32
			var armed atomic.Bool
			start := time.Now().UTC().Add(-time.Minute)
			peerPin := sha256.Sum256([]byte("enrolled caller test value"))
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer fixture-token" || r.Method != http.MethodGet || r.URL.RawQuery != "" {
					t.Error("unexpected fence enrollment request")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if !armed.Load() {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				name, fields, id, immutable := "", map[string]string{}, uid, true
				switch r.URL.Path {
				case cnpgFenceEnrollmentPath + cnpgKindFenceEpochRecord:
					name = cnpgKindFenceEpochRecord
					epoch := cnpgKindWriterFenceEpoch{Version: 1, APIServer: cnpgAuditAPIServerFile{Origin: origin, UID: uid,
						SPKISHA256: hex.EncodeToString(serverPin[:])}, Namespace: cnpgAuditNamespaceFile{InstallationID: "iori-kind",
						ClusterID: "iori-kind", Name: "prt-cnpg", UID: uid}, ConfigurationSHA256: hex.EncodeToString(peerPin[:]),
						CreateWebhookName: "cnpg-create.iori.pro-robotech.io", ProcessStart: start.Format(time.RFC3339Nano),
						CoveredFrom: start.Add(time.Second).Format(time.RFC3339Nano)}
					epoch.Node.Name, epoch.Node.UID = "iori-control-plane", uid
					switch fail {
					case "wrong kube pin":
						epoch.APIServer.SPKISHA256 = hex.EncodeToString(peerPin[:])
					case "foreign node":
						epoch.Node.Name = "foreign-control-plane"
					case "invalid cut":
						epoch.CoveredFrom = start.Add(-time.Second).Format(time.RFC3339Nano)
					case "replaced epoch":
						if reads.Add(1) > 1 {
							id = replacement
						}
					}
					raw, err := json.Marshal(epoch)
					if err != nil {
						t.Error(err)
					}
					fields["authority.json"] = string(raw)
				case cnpgFenceEnrollmentPath + cnpgKindFencePinsRecord:
					name = cnpgKindFencePinsRecord
					fields["wal-client.spki.sha256"] = hex.EncodeToString(peerPin[:])
					immutable = fail != "mutable caller"
				default:
					t.Errorf("unexpected fence read %s", r.URL)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "immutable": immutable, "data": fields,
					"metadata": map[string]string{"name": name, "namespace": "prt-cnpg", "uid": id, "resourceVersion": "31"}})
			}))
			defer server.Close()
			origin, serverPin = server.URL, sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			bootstrap, err := ioriclient.NewSingleExchangeTransport("")
			if err != nil {
				t.Fatal(err)
			}
			bootstrap.TLSClientConfig.RootCAs = roots
			dir := t.TempDir()
			token := filepath.Join(dir, "token")
			if err := os.WriteFile(token, []byte("fixture-token"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, private, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			authority := cnpgKindWriterFenceAuthority{cfg: cnpgKindWriterFenceAuthorityConfig{origin: origin, kubeCAFile: filepath.Join(dir, "ca"),
				tokenFile: token, cnpgKindWriterFenceProfile: cnpgKindWriterFenceProfile{Version: 1, InstallationID: "iori-kind", ControlPlaneNode: "iori-control-plane"}},
				roots: roots, webhookCA: ca, signingKey: private, bootstrap: cnpgKindWriterFenceHTTPClient(bootstrap)}
			defer authority.stop()
			if _, _, err := authority.open(t.Context()); err == nil {
				t.Fatal("fence bootstrapped before the enrollment arrived")
			}
			armed.Store(true)
			fence, pin, err := authority.open(t.Context())
			if fail == "" || fail == "replaced epoch" {
				if err != nil || fence == nil || pin != peerPin {
					t.Fatalf("fence did not accept authenticated enrollment: %v", err)
				}
			} else if err == nil || fence != nil {
				t.Fatal("fence accepted invalid enrollment")
			}
			if fail == "replaced epoch" {
				if got, _, err := authority.open(t.Context()); err == nil || got != nil {
					t.Fatal("fence accepted a replacement immutable epoch")
				}
			}
		})
	}
}
