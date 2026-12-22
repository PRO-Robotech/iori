//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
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

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func TestCNPGKindWriterFenceUsesTheInstalledAPIServerEpoch(t *testing.T) {
	const uid = "13651b25-4f9a-4735-bfd2-c5bd0e12e561"
	const replacement = "13651b25-4f9a-4735-bfd2-c5bd0e12e562"
	const peerUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e563"
	const nodeUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e564"
	for _, fail := range []string{"", "wrong kube TLS pin", "wrong epoch pin", "mutable caller", "foreign node", "invalid cut", "replaced epoch", "foreign caller UID"} {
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
						SPKISHA256: hex.EncodeToString(serverPin[:])}, Namespace: cnpgAuditNamespaceFile{InstallationID: "iori-mvp",
						ClusterID: "iori-kind", Name: "prt-cnpg", UID: uid}, ConfigurationSHA256: hex.EncodeToString(peerPin[:]),
						CreateWebhookName: "cnpg-create.iori.pro-robotech.io", ProcessStart: start.Format(time.RFC3339Nano),
						CoveredFrom: start.Add(time.Second).Format(time.RFC3339Nano)}
					epoch.Node.Name, epoch.Node.UID = "iori-control-plane", nodeUID
					switch fail {
					case "wrong epoch pin":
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
					fields["source.sha256"] = hex.EncodeToString(peerPin[:])
				case cnpgFenceEnrollmentPath + cnpgKindFencePinsRecord:
					name = cnpgKindFencePinsRecord
					fields = map[string]string{"target-client.spki.sha256": hex.EncodeToString(peerPin[:]),
						"approval.ed25519": "", "capture.ed25519": "", "audit.ed25519": "", "lease.ed25519": "",
						"reader-server.spki.sha256": "", "wal-client.spki.sha256": ""}
					id = peerUID
					if fail == "foreign caller UID" {
						id = replacement
					}
					immutable = fail != "mutable caller"
				default:
					t.Errorf("unexpected fence read %s", r.URL)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "immutable": immutable, "data": fields,
					"metadata": map[string]any{"name": name, "namespace": "prt-cnpg", "uid": id, "resourceVersion": "31",
						"labels":      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
						"annotations": map[string]string{"meta.helm.sh/release-name": "cnpg", "meta.helm.sh/release-namespace": "prt-cnpg"}}})
			}))
			defer server.Close()
			origin, serverPin = server.URL, sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			kubePin := serverPin
			if fail == "wrong kube TLS pin" {
				kubePin = peerPin
			}
			transport, err := dbordereffect.NewCNPGKubernetesTransport("/test/roots", roots, kubePin)
			if err != nil {
				t.Fatal(err)
			}
			dir := protectedFixtureDir(t)
			token := filepath.Join(dir, "token")
			if err := os.WriteFile(token, []byte("fixture-token"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, private, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			authority := cnpgFenceController{
				profile: cnpgKindWriterFenceProfile{APIServer: cnpgAuditAPIServerFile{Origin: origin, UID: uid, SPKISHA256: hex.EncodeToString(serverPin[:])},
					ControlPlaneNode: "iori-control-plane", AuditEpochUID: uid, QualificationPublicUID: peerUID},
				kubeCAFile: "/test/roots", tokenFile: token, kubePin: kubePin,
				roots: roots, webhookCA: ca, signingKey: private, kube: &http.Client{Transport: transport},
				confirmInterval: func(context.Context, string, [sha256.Size]byte) (string, time.Time, time.Time, error) {
					t.Error("enrollment wrote an interval")
					return "", time.Time{}, time.Time{}, nil
				},
			}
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
