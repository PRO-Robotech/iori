// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestRenderedTenantTLSGuards(t *testing.T) {
	dir := os.Getenv("IORI_TEST_RENDERED_DB_CONFIG_DIR")
	if dir == "" {
		t.Skip("requires the packaged CNPG admission render")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "tenant-guards.json"))
	if err != nil {
		t.Fatal(err)
	}
	const nsUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e562"
	const tlsUID = "10000000-1234-4234-8234-000000000002"
	const ownerUID = "75499171-a099-4d3a-be59-62f5a8bf305f"
	const actorUID = "781e605e-29ae-4e16-bd8d-b3cadbedde83"
	ns := dbordereffect.NamespaceTarget{Namespace: "prt-cnpg", ClusterID: "iori-kind", NamespaceUID: nsUID,
		Scope: dborderowner.Scope{InstallationID: "iori-mvp", Address: store.Address{AccountID: "acct", ProjectID: "project",
			ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}}
	source := CNPGQualificationServerCA{SecretName: "iori-cnpg-server-ca", SecretUID: "f488617a-1bdf-4d5f-abdc-c719cd650e61",
		RootDERSHA256: "sha256:" + strings.Repeat("a", 64), IssuerName: "bao-iori-cnpg-tenant-server", IssuerUID: "2a83e409-b66c-4928-8e9e-eb88b2c03f16",
		CASecretWriter:  dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-openbao:openbao-platform-controller", UID: ownerUID},
		TLSSecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-cert-manager:cert-manager", UID: tlsUID}}
	for _, test := range []struct {
		fault string
		want  error
	}{
		{"valid", nil},
		{"recreated CA writer", dborderowner.ErrDenied},
		{"altered CA destination", dborderowner.ErrDenied},
		{"stale", dborderowner.ErrDenied},
		{"warning", dborderowner.ErrDenied},
		{"other selector", dborderowner.ErrDenied},
		{"audit only", dborderowner.ErrDenied},
		{"altered signer", dborderowner.ErrDenied},
		{"superseded namespace", dborderowner.ErrDenied},
		{"unowned", dborderowner.ErrDenied},
		{"no binding", dborderowner.ErrUnavailable},
	} {
		fault := test.fault
		t.Run(fault, func(t *testing.T) {
			type object = map[string]any
			var list []object
			if err := json.Unmarshal(raw, &list); err != nil || len(list) != 8 {
				t.Fatal("expected four rendered policies and bindings")
			}
			entries := map[string]object{}
			metadata := func(name, release, uid string) object {
				return object{"uid": uid, "name": name, "resourceVersion": "900", "generation": 1,
					"labels":      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
					"annotations": map[string]string{"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": "prt-" + release}}
			}
			m := metadata("openbao-platform-controller", "openbao", ownerUID)
			delete(m, "generation")
			m["namespace"] = "prt-openbao"
			if fault == "recreated CA writer" {
				m["uid"] = "00000000-0000-4000-8000-000000000090"
			}
			entries["/api/v1/namespaces/prt-openbao/serviceaccounts/openbao-platform-controller"] = object{
				"apiVersion": "v1", "kind": "ServiceAccount", "metadata": m, "automountServiceAccountToken": false}
			for i, obj := range list {
				name := obj["metadata"].(object)["name"].(string)
				release := "iori"
				if name == "openbao-consumer-cas" {
					release = "openbao"
				}
				meta := metadata(name, release, fmt.Sprintf("00000000-0000-4000-8000-%012d", i+1))
				obj["metadata"] = meta
				spec := obj["spec"].(object)
				path := "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/"
				if obj["kind"] == "ValidatingAdmissionPolicy" {
					constraints := spec["matchConstraints"].(object)
					constraints["objectSelector"], constraints["namespaceSelector"] = object{}, object{}
					status := object{"observedGeneration": 1, "typeChecking": object{}}
					obj["status"] = status
					if name == "openbao-consumer-cas" && fault == "altered CA destination" {
						condition := spec["matchConditions"].([]any)[0].(object)
						condition["expression"] = strings.ReplaceAll(condition["expression"].(string), "iori-cnpg-server-ca", "other-ca")
					}
					if name == "iori-cnpg-tenant-secrets" {
						switch fault {
						case "stale":
							status["observedGeneration"] = 0
						case "warning":
							status["typeChecking"] = object{"expressionWarnings": []any{object{"warning": "invalid issuer"}}}
						case "unowned":
							delete(meta, "labels")
						case "other selector":
							constraints["objectSelector"] = object{"matchLabels": map[string]string{"x": "true"}}
						case "altered signer", "superseded namespace":
							rules := spec["validations"].([]any)
							for _, rule := range rules {
								field := rule.(object)
								pin := tlsUID
								if fault == "superseded namespace" {
									pin = nsUID
								}
								field["expression"] = strings.ReplaceAll(field["expression"].(string), pin, actorUID)
							}
						}
					}
				} else {
					path = "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings/"
					if name == "openbao-consumer-cas" {
						if fault == "audit only" {
							spec["validationActions"] = []string{"Audit"}
						}
						if fault == "no binding" {
							continue
						}
					}
				}
				entries[path+name] = obj
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer fixture" || r.URL.RawQuery != "" {
					t.Error("unexpected request")
				}
				obj := entries[r.URL.Path]
				if obj == nil {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(obj)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			reader, err := NewCNPGQualificationProfileReader(CNPGQualificationProfileConfig{Origin: server.URL, CAFile: "/fixture/roots", RootCAs: roots,
				ServerSPKISHA256: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo), Timeout: 3 * time.Second,
				Credentials: func(context.Context) (string, error) { return "fixture", nil }, Namespace: ns, Actor: dbordereffect.WriterIdentity{
					Username: dbordereffect.CNPGQualificationActorUsername, UID: actorUID}, Managed: true, ServerCA: &source,
				ProfileConfigMap: dbordereffect.CNPGQualificationProfile, ProfileConfigMapUID: "00000000-0000-4000-8000-000000000099",
				GuardName: dbordereffect.CNPGQualificationGuardName(nsUID, actorUID), LiveWebhookConfig: "native-webhook",
				CNPGValidatingWebhookConfig: "validating-webhook", CNPGMutatingWebhookConfig: "mutating-webhook",
				OperatorNamespace: "prt-cnpg", OperatorDeployment: "cnpg", OperatorContainer: "manager"})
			if err != nil {
				t.Fatal(err)
			}
			if err = reader.ConfirmTenantTLSGuards(t.Context()); !errors.Is(err, test.want) {
				t.Fatalf("rendered TLS guard validation: got %v, want %v", err, test.want)
			}
		})
	}
}

func TestRenderedMigrationTenantTLSGuards(t *testing.T) {
	dir := os.Getenv("IORI_TEST_RENDERED_CNPG_MIGRATION")
	if dir == "" {
		t.Skip("requires the packaged migration guard render")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "migration-guards.json"))
	if err != nil {
		t.Fatal(err)
	}
	const nsUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e562"
	const tlsUID = "10000000-1234-4234-8234-000000000002"
	var docs []struct {
		Kind     string
		Metadata struct{ Name string }
		Spec     map[string]any
	}
	if err := json.Unmarshal(raw, &docs); err != nil {
		t.Fatal(err)
	}
	policies, bindings := map[string]qualificationObservation{}, map[string]qualificationObservation{}
	for _, doc := range docs {
		var destination map[string]qualificationObservation
		observed := qualificationObservation{Metadata: qualificationMetadata{Generation: 2}}
		switch doc.Kind {
		case "ValidatingAdmissionPolicy":
			constraints := doc.Spec["matchConstraints"].(map[string]any)
			constraints["objectSelector"], constraints["namespaceSelector"] = map[string]any{}, map[string]any{}
			observed.Status = json.RawMessage(`{"observedGeneration":2,"typeChecking":{}}`)
			destination = policies
		case "ValidatingAdmissionPolicyBinding":
			destination = bindings
		default:
			t.Fatal("unexpected admission resource")
		}
		value, err := json.Marshal(doc.Spec)
		if err != nil {
			t.Fatal(err)
		}
		value, err = jcs.Transform(value)
		if err != nil {
			t.Fatal(err)
		}
		observed.Material = map[string]json.RawMessage{"spec": value}
		destination[doc.Metadata.Name] = observed
	}
	for _, guard := range tenantTLSGuards {
		if guard.migrationDigest == "" {
			continue
		}
		policy, binding := policies[guard.name], bindings[guard.name]
		if !guard.matches(policy, binding, nsUID, tlsUID, true) || guard.matches(policy, binding, nsUID, tlsUID, false) {
			t.Fatalf("policy %q did not select exactly the V3 contract", guard.name)
		}
		policy.Status = json.RawMessage(`{"observedGeneration":1,"typeChecking":{}}`)
		if guard.matches(policy, binding, nsUID, tlsUID, true) {
			t.Fatalf("policy %q accepted stale type checking", guard.name)
		}
	}
}
