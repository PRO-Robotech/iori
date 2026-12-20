// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestCNPGMigrationSecretMetadataRequiresTheCurrentCertificateRevision(t *testing.T) {
	const namespaceUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e567"
	const certificateUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e568"
	const secretUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e569"
	const rootUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e570"
	const caWriter = "13651b25-4f9a-4735-bfd2-c5bd0e12e571"
	const tlsWriter = "13651b25-4f9a-4735-bfd2-c5bd0e12e572"
	scope := dborderowner.Scope{InstallationID: "installation", Address: store.Address{AccountID: "account",
		ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	ns := dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "iori-kind", Namespace: "prt-cnpg", NamespaceUID: namespaceUID}
	order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "db"}, AttemptID: tlsWriter, DecisionID: caWriter}
	enrollment := CNPGQualificationServerCA{SecretName: "iori-cnpg-server-ca", SecretUID: rootUID,
		RootDERSHA256:   "sha256:" + strings.Repeat("a", 64),
		CASecretWriter:  dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-openbao:openbao-platform-controller", UID: caWriter},
		TLSSecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-cert-manager:cert-manager", UID: tlsWriter}}
	profile := dbordereffect.CNPGOrderPlanProfile{Namespace: ns, AccountCA: enrollment.accountEnrollment(ns), RestrictRuntimeHBA: true}
	targets, err := dbordereffect.CNPGMigrationOrderTargets(profile, order)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"", "certificate changed", "stale UID", "stale revision", "unexpected Secret body"} {
		t.Run(fault, func(t *testing.T) {
			var certReads, secretReads atomic.Int32
			name := targets.Broker.Name
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.Header.Get("Authorization") != "Bearer reader" || req.URL.RawQuery != "" {
					t.Error("unexpected metadata request")
				}
				w.Header().Set("Content-Type", "application/json")
				m := map[string]any{"name": name, "namespace": ns.Namespace, "resourceVersion": "16"}
				var obj map[string]any
				switch req.URL.Path {
				case "/apis/cert-manager.io/v1/namespaces/prt-cnpg/certificates/" + name:
					m["uid"], m["generation"] = certificateUID, 1
					if certReads.Add(1) > 1 && fault == "certificate changed" {
						m["resourceVersion"] = "17"
					}
					obj = map[string]any{"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "metadata": m,
						"status": map[string]any{"revision": 2, "notAfter": time.Now().Add(time.Hour), "conditions": []any{
							map[string]any{"type": "Ready", "status": "True", "observedGeneration": 1},
						}}}
				case "/api/v1/namespaces/prt-cnpg/secrets/" + name:
					secretReads.Add(1)
					if req.Header.Get("Accept") != "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1" {
						t.Error("a metadata-only read requested private key material")
					}
					m["uid"] = secretUID
					m["annotations"] = map[string]string{"cert-manager.io/certificate-name": name,
						"cert-manager.io/issuer-name": targets.Broker.IssuerName,
						"cert-manager.io/issuer-kind": "Issuer", "cert-manager.io/issuer-group": "cert-manager.io"}
					obj = map[string]any{"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadata", "metadata": m}
					if fault == "unexpected Secret body" {
						obj["data"] = map[string]string{"tls.key": "c2FtcGxl"}
					}
				default:
					t.Error("unexpected resource")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(obj)
			}))
			defer server.Close()
			origin, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			profiles := CNPGQualificationProfileReader{client: server.Client(), api: *origin,
				config: CNPGQualificationProfileConfig{Namespace: ns, ServerCA: &enrollment,
					Migration: &CNPGMigrationInstallation{}, Timeout: time.Second}}
			query := CNPGMigrationSecretQuery{Namespace: ns, Order: order, Target: targets.Broker, CertificateUID: certificateUID, Revision: 2}
			switch fault {
			case "stale UID":
				query.CertificateUID = rootUID
			case "stale revision":
				query.Revision--
			}
			got, err := profiles.ReadMigrationSecretMetadata(t.Context(), query, func(context.Context) (string, error) { return "reader", nil })
			if fault == "" {
				if err != nil || got.Item.UID != secretUID || secretReads.Load() != 1 || certReads.Load() != 2 {
					t.Fatalf("current certificate did not return its metadata: %v", err)
				}
				return
			}
			if err == nil || got != (dbordereffect.CNPGMaterialRevision{}) {
				t.Fatalf("metadata escaped the enrolled Certificate lifetime: %v", err)
			}
			if (fault == "stale UID" || fault == "stale revision") && secretReads.Load() != 0 {
				t.Fatal("queried a Secret before confirming the Certificate lifetime")
			}
		})
	}
}
