// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGServerCertificatePrecedesQualificationAndRecoversCreate(t *testing.T) {
	for _, mode := range []string{"new", "lost", "concurrent", "denied", "other-404", "stale", "wrong SAN", "foreign", "no namespace", "bad-pin"} {
		t.Run(mode, func(t *testing.T) {
			ports := databaseOrderRuntimeFixture().Owner.CNPG
			writer := &ports.Writer
			order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: writer.Namespace.Scope, RequestID: "postgres"},
				AttemptID: "00000000-0000-4000-8000-000000000021", DecisionID: "00000000-0000-4000-8000-000000000022"}
			cfg := dborderbridge.CNPGQualificationServerCA{
				SecretName: "iori-cnpg-server-ca", SecretUID: "00000000-0000-4000-8000-000000000041",
				RootDERSHA256: "sha256:" + strings.Repeat("a", 64), IssuerName: tenantCertificateIssuer, IssuerUID: "00000000-0000-4000-8000-000000000042",
				CASecretWriter:  dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-openbao:openbao-platform-controller", UID: "00000000-0000-4000-8000-000000000043"},
				TLSSecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-cert-manager:cert-manager", UID: "00000000-0000-4000-8000-000000000044"},
			}
			var enrollment AssignmentDatabaseCNPG
			enrollment.file.Kubernetes.ServerCA = &cfg
			profile := dbordereffect.CNPGOrderPlanProfile{Namespace: writer.Namespace, Writer: writer.Writer,
				AccountCA: dbordereffect.CNPGAccountCAEnrollment{AccountID: order.Key.Scope.Address.AccountID, RootDERSHA256: cfg.RootDERSHA256,
					CASecret: dbordereffect.CNPGMaterialItem{Name: cfg.SecretName, UID: cfg.SecretUID}, CASecretWriter: cfg.CASecretWriter, TLSSecretWriter: cfg.TLSSecretWriter}}
			ports.Plan.Profile = profile
			trust, err := dbordereffect.CNPGAccountServerTrustCoordinates(profile, order)
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			var calls []string
			var document map[string]any
			ready := false
			preparations := 0
			name := trust.TLSSecret.Name
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, r.Method)
				if r.Header.Get("Authorization") != "Bearer projected.kind.test" || r.URL.RawQuery != "" || r.Header.Get("Accept") != "application/json" {
					t.Error("credential or request parameters")
				}
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodPost && r.URL.Path == tenantCertificatePath {
					if mode == "denied" {
						w.WriteHeader(403)
						return
					}
					if document != nil || json.NewDecoder(r.Body).Decode(&document) != nil {
						t.Error("second or malformed create")
						w.WriteHeader(500)
						return
					}
					spec := document["spec"].(map[string]any)
					m := document["metadata"].(map[string]any)
					if m["name"] != name || m["namespace"] != "prt-cnpg" || spec["secretName"] != name ||
						spec["issuerRef"].(map[string]any)["name"] != "bao-iori-cnpg-tenant-server" ||
						!reflect.DeepEqual(spec["dnsNames"], []any{trust.ServerDNS}) ||
						!reflect.DeepEqual(spec["usages"], []any{"digital signature", "server auth"}) {
						t.Error("certificate scope")
					}
					m["uid"] = "00000000-0000-4000-8000-000000000093"
					m["resourceVersion"] = "154"
					m["generation"] = 1
					if mode == "wrong SAN" {
						spec["dnsNames"] = []string{"other.prt-cnpg.svc"}
					}
					if mode == "foreign" {
						m["annotations"] = map[string]string{"cert-manager.io/issue-temporary-certificate": "true"}
					}
					if mode == "lost" {
						panic(http.ErrAbortHandler)
					}
					if mode == "concurrent" {
						w.WriteHeader(409)
						return
					}
					w.WriteHeader(201)
					return
				}
				if r.Method != http.MethodGet || r.URL.Path != tenantCertificatePath+"/"+name {
					t.Error("unexpected request")
					w.WriteHeader(403)
					return
				}
				if document == nil {
					w.WriteHeader(404)
					if mode == "other-404" {
						_, _ = w.Write([]byte("{}"))
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "apiVersion": "v1", "reason": "NotFound", "code": 404,
						"details": map[string]string{"kind": "certificates", "group": "cert-manager.io", "name": name}})
					return
				}
				if ready {
					generation := 1
					if mode == "stale" {
						generation = 0
					}
					document["status"] = map[string]any{"revision": 1, "notAfter": time.Now().Add(time.Hour).UTC(),
						"conditions": []map[string]any{{"type": "Ready", "status": "True", "observedGeneration": generation}}}
				}
				_ = json.NewEncoder(w).Encode(document)
			}))
			defer server.Close()
			writer.Origin, writer.CAFile, writer.Timeout = server.URL, "/projected/kube/ca.crt", 3*time.Second
			writer.RootCAs = x509.NewCertPool()
			writer.RootCAs.AddCert(server.Certificate())
			writer.ServerSPKISHA256 = sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
			if mode == "bad-pin" {
				writer.ServerSPKISHA256[0] ^= 1
			}
			writer.Credentials = func(context.Context, dbordereffect.NamespaceTarget, dbordereffect.WriterIdentity) (string, error) {
				return "projected.kind.test", nil
			}
			writer.VerifyNamespace = func(_ context.Context, ns dbordereffect.NamespaceTarget) error {
				if mode == "no namespace" || ns != profile.Namespace {
					return dborderowner.ErrDenied
				}
				return nil
			}
			ports.PrepareQualification = func(_ context.Context, got dborderowner.EffectOrder) error {
				if got != order {
					t.Error("order changed")
				}
				preparations++
				return nil
			}
			if err := bindCNPGServerCertificate(&enrollment, &ports); err != nil {
				t.Fatal(err)
			}
			wrong := order
			wrong.Key.Scope.Address.AccountID = "foreign"
			if err := ports.PrepareQualification(t.Context(), wrong); err == nil {
				t.Fatal("foreign scope")
			}
			first := ports.PrepareQualification(t.Context(), order)
			if first == nil || preparations != 0 {
				t.Fatal("qualified before ready")
			}
			mu.Lock()
			ready = true
			mu.Unlock()
			switch mode {
			case "new", "lost", "concurrent", "stale":
				if !errors.Is(first, dborderowner.ErrUnavailable) {
					t.Fatalf("pending certificate: %v", first)
				}
				err = ports.PrepareQualification(t.Context(), order)
				if mode == "stale" {
					if !errors.Is(err, dborderowner.ErrUnavailable) || preparations != 0 {
						t.Fatal("accepted stale generation")
					}
				} else if err != nil || preparations != 1 {
					t.Fatalf("ready readback: %v, calls %d", err, preparations)
				}
			case "wrong SAN", "foreign", "denied":
				if !errors.Is(first, dborderowner.ErrDenied) {
					t.Fatalf("unexpected conflict: %v", first)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			want := "GET POST GET GET"
			switch mode {
			case "wrong SAN", "foreign":
				want = "GET POST GET"
			case "other-404":
				want = "GET"
			case "denied":
				want = "GET POST"
			case "bad-pin", "no namespace":
				want = ""
			}
			if got := strings.Join(calls, " "); got != want {
				t.Fatalf("exchanges %s, want %s", got, want)
			}
		})
	}
}
