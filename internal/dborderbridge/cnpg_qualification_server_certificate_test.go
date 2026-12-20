// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestCNPGQualificationChecksPublicServerCertificateAndScopedSecretUID(t *testing.T) {
	for _, fail := range []string{"", "foreign trust", "foreign SAN", "foreign CSR", "foreign requester", "foreign Secret UID", "private CA data"} {
		t.Run(fail, func(t *testing.T) {
			const caUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e561"
			const certUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e562"
			const requestUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e563"
			const secretUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e564"
			const otherReader = "13651b25-4f9a-4735-bfd2-c5bd0e12e565"
			const issuerUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e566"
			const nsUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e567"
			const actorUID = "13651b25-4f9a-4735-bfd2-c5bd0e12e568"
			var key = func() *ecdsa.PrivateKey {
				signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return signing
			}
			scope := dborderowner.Scope{InstallationID: "installation", Address: store.Address{AccountID: "account",
				ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
			namespace := dbordereffect.NamespaceTarget{Scope: scope, ClusterID: "iori-kind", Namespace: "prt-cnpg", NamespaceUID: nsUID}
			order := dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "db"}, AttemptID: actorUID, DecisionID: otherReader}
			now := time.Now().UTC().Truncate(time.Second)
			root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
				BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
			rootKey := key()
			rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
			if err != nil {
				t.Fatal(err)
			}
			source := CNPGQualificationServerCA{SecretName: "iori-cnpg-server-ca", SecretUID: caUID,
				RootDERSHA256: fmt.Sprintf("sha256:%x", sha256.Sum256(rootDER)), IssuerName: "bao-iori-cnpg-tenant-server", IssuerUID: issuerUID,
				CASecretWriter:  dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-openbao:openbao-platform-controller", UID: otherReader},
				TLSSecretWriter: dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-cert-manager:cert-manager", UID: actorUID}}
			if fail == "foreign trust" {
				source.RootDERSHA256 = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("unrelated root")))
			}
			profile := dbordereffect.CNPGOrderPlanProfile{Namespace: namespace, AccountCA: source.accountEnrollment(namespace)}
			trust, err := dbordereffect.CNPGAccountServerTrustCoordinates(profile, order)
			if err != nil {
				t.Fatal(err)
			}
			name, san := trust.TLSSecret.Name, []string{trust.ServerDNS}
			other := profile
			other.Namespace.Scope.Address.EnvironmentID = "ien-00000000000000002"
			otherOrder := order
			otherOrder.Key.Scope = other.Namespace.Scope
			otherTrust, err := dbordereffect.CNPGAccountServerTrustCoordinates(other, otherOrder)
			if err != nil || otherTrust.TLSSecret.Name == name {
				t.Fatal("two environments in prt-cnpg have the same certificate name")
			}
			leaf := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), DNSNames: san,
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			if fail == "foreign SAN" {
				leaf.DNSNames = []string{otherTrust.ServerDNS}
			}
			leafKey := key()
			leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, rootKey)
			if err != nil {
				t.Fatal(err)
			}
			csrKey := leafKey
			if fail == "foreign CSR" {
				csrKey = key()
			}
			csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: san}, csrKey)
			if err != nil {
				t.Fatal(err)
			}
			ref := map[string]any{"name": source.IssuerName, "kind": "Issuer", "group": "cert-manager.io"}
			certMetadata := map[string]any{"name": name, "namespace": namespace.Namespace, "uid": certUID,
				"resourceVersion": "19", "generation": 1}
			user := source.TLSSecretWriter
			if fail == "foreign requester" {
				user.UID = otherReader
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				var obj map[string]any
				switch req.URL.Path {
				case "/api/v1/namespaces/prt-cnpg/secrets/iori-cnpg-server-ca":
					data := map[string][]byte{"ca.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})}
					if fail == "private CA data" {
						data["ca.key"] = []byte("synthetic private value")
					}
					obj = map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "immutable": true, "metadata": map[string]string{
						"name": source.SecretName, "uid": caUID, "namespace": namespace.Namespace, "resourceVersion": "7"}, "data": data}
				case "/apis/cert-manager.io/v1/namespaces/prt-cnpg/certificates/" + name:
					obj = map[string]any{"apiVersion": cnpgServerCertificateVersion, "kind": "Certificate", "metadata": certMetadata,
						"spec": map[string]any{"secretName": name, "issuerRef": ref, "dnsNames": san, "usages": cnpgServerCertUsages},
						"status": map[string]any{"revision": 1, "notAfter": leaf.NotAfter, "conditions": []any{
							map[string]any{"type": "Ready", "status": "True", "observedGeneration": 1},
						}}}
				case "/apis/cert-manager.io/v1/namespaces/prt-cnpg/certificaterequests/" + name + "-1":
					obj = map[string]any{"apiVersion": cnpgServerCertificateVersion, "kind": "CertificateRequest", "metadata": map[string]any{
						"name": name + "-1", "namespace": namespace.Namespace, "uid": requestUID, "resourceVersion": "17",
						"annotations":     map[string]string{"cert-manager.io/certificate-name": name, "cert-manager.io/certificate-revision": "1"},
						"ownerReferences": []any{map[string]string{"apiVersion": cnpgServerCertificateVersion, "kind": "Certificate", "name": name, "uid": certUID}}},
						"spec": map[string]any{"issuerRef": ref, "username": user.Username, "uid": user.UID, "usages": cnpgServerCertUsages,
							"request": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})},
						"status": map[string]any{"certificate": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), "conditions": []any{
							map[string]any{"type": "Approved", "status": "True"}, map[string]any{"type": "Ready", "status": "True", "reason": "Issued"}}}}
				default:
					t.Errorf("unexpected native request %s", req.URL)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(obj)
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			actor := dbordereffect.WriterIdentity{Username: dbordereffect.CNPGQualificationActorUsername, UID: actorUID}
			r, err := NewCNPGQualificationProfileReader(CNPGQualificationProfileConfig{Origin: server.URL, CAFile: "/fixture/roots",
				RootCAs: roots, ServerSPKISHA256: sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo), Timeout: time.Second,
				Credentials: func(context.Context) (string, error) { return "public-token", nil }, Namespace: namespace, Actor: actor, Managed: true,
				ServerCA: &source, ReadServerCert: func(_ context.Context, q CNPGServerCertificateQuery) (dbordereffect.CNPGMaterialRevision, error) {
					if q.Order != order || q.Namespace != namespace || q.Secret.Name != name || q.Revision != 1 || q.CertificateUID != certUID {
						t.Fatal("metadata authority received foreign coordinates")
					}
					id := secretUID
					if fail == "foreign Secret UID" {
						id = caUID
					}
					return dbordereffect.CNPGMaterialRevision{Item: dbordereffect.CNPGMaterialItem{Name: name, UID: id}, ResourceVersion: "18"}, nil
				}, ProfileConfigMap: dbordereffect.CNPGQualificationProfile, ProfileConfigMapUID: otherReader,
				GuardName: dbordereffect.CNPGQualificationGuardName(nsUID, actorUID), LiveWebhookConfig: "native-webhook",
				CNPGValidatingWebhookConfig: "validating-webhook", CNPGMutatingWebhookConfig: "mutating-webhook",
				OperatorNamespace: "prt-cnpg", OperatorDeployment: "cnpg", OperatorContainer: "manager"})
			if err != nil {
				t.Fatal(err)
			}
			got, err := r.ReadServerCertificate(t.Context(), profile, order)
			if fail != "" {
				if err == nil || len(got.LeafChain) != 0 {
					t.Fatal("foreign server certificate evidence escaped validation")
				}
				return
			}
			if err != nil || got.Secret.Item.UID != secretUID || got.LeafDERSHA256 != fmt.Sprintf("sha256:%x", sha256.Sum256(leafDER)) ||
				!got.NotAfter.Equal(leaf.NotAfter) || strings.Contains(string(got.LeafChain), "PRIVATE KEY") {
				t.Fatalf("public server certificate was not authenticated: %v", err)
			}
		})
	}
}
