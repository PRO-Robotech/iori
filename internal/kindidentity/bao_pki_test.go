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
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const kindPKITestToken = "first-initialization-credential"

type kindPKITestStep struct {
	method string
	path   string
	fields map[string]any
	reply  map[string]any
}

func TestPrepareKindPKI(t *testing.T) {
	for _, tc := range []struct {
		name         string
		profile      kindPKIProfile
		catalogueLen int
		issuerCount  int
		nativeJobs   bool
	}{
		{"iori-base", unifiedKindPKIProfile, 29, 26, false},
		{"iori-database", databaseKindPKIProfile, 30, 27, false},
		{"iori-database-with-jobs", databaseKindPKIProfile, 30, 27, true},
		{"full", fullKindPKIProfile, 33, 30, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps, want := kindPKIInstallationFixture(t, tc.profile, tc.nativeJobs)
			bao, calls := serveKindPKIFixture(t, steps)
			anchors, err := bao.prepareKindPKI(t.Context(), kindPKITestToken, tc.profile, tc.nativeJobs)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(anchors, want) || len(anchors) != tc.catalogueLen {
				t.Fatalf("unexpected public trust catalogue: got %d entries, want %d", len(anchors), tc.catalogueLen)
			}
			issuers := 0
			for key, value := range anchors {
				if strings.HasSuffix(key, ".ca.crt") {
					issuers++
				}
				if strings.HasSuffix(value, "\n") {
					t.Fatalf("public trust entry %s contains a trailing line break", key)
				}
			}
			if issuers != tc.issuerCount {
				t.Fatalf("OpenBao issuers = %d, want %d", issuers, tc.issuerCount)
			}
			if got := calls.Load(); got != int32(len(steps)) {
				t.Fatalf("OpenBao requests = %d, want %d", got, len(steps))
			}
		})
	}
}

func TestKyvernoIssuerUsage(t *testing.T) {
	for _, usage := range []string{"issuing-certificates", "issuing-certificates,read-only", "read-only,issuing-certificates"} {
		if !issuingOnly(usage) {
			t.Fatalf("rejected issuing usage %q", usage)
		}
	}
	for _, usage := range []string{"", "read-only", "crl-signing,issuing-certificates,read-only", "issuing-certificates,ocsp-signing", "issuing-certificates,other"} {
		if issuingOnly(usage) {
			t.Fatalf("accepted unexpected usage %q", usage)
		}
	}
}

func TestPrepareKindPKIStopsOnInvalidCA(t *testing.T) {
	tests := []struct {
		name string
		step int
		edit func([]kindPKITestStep)
		want string
	}{
		{
			name: "private key returned", step: 1, want: "invalid OpenBao Kind root CA",
			edit: func(steps []kindPKITestStep) { steps[1].reply["private_key"] = "unexpected-private-key" },
		},
		{
			name: "invalid issuer reference", step: 1, want: "invalid OpenBao Kind root CA",
			edit: func(steps []kindPKITestStep) { steps[1].reply["issuer_id"] = "../foreign" },
		},
		{
			name: "CSR for different subject", step: 3, want: "invalid intermediate CA certificate request",
			edit: func(steps []kindPKITestStep) { steps[3].reply["csr"] = steps[12].reply["csr"] },
		},
		{
			name: "unverified CSR signature", step: 3, want: "invalid intermediate CA certificate request",
			edit: func(steps []kindPKITestStep) {
				block, _ := pem.Decode([]byte(steps[3].reply["csr"].(string)))
				block.Bytes[len(block.Bytes)-1] ^= 1
				steps[3].reply["csr"] = string(pem.EncodeToMemory(block))
			},
		},
		{
			name: "signed CA chain switched", step: 4, want: "invalid signed intermediate CA certificate",
			edit: func(steps []kindPKITestStep) {
				intermediate := steps[4].reply["certificate"].(string)
				steps[4].reply["ca_chain"] = []string{intermediate, intermediate}
			},
		},
		{
			name: "unsigned CA instead of intermediate", step: 4, want: "invalid signed intermediate CA certificate",
			edit: func(steps []kindPKITestStep) { steps[4].reply["certificate"] = steps[1].reply["certificate"] },
		},
		{
			name: "issuer attached to foreign key", step: 5, want: "unexpected imported CA issuer binding",
			edit: func(steps []kindPKITestStep) {
				steps[5].reply["mapping"].(map[string]string)[kindPKITestID(103)] = kindPKITestID(108)
			},
		},
		{
			name: "different enabled issuer", step: 7, want: "unexpected persisted intermediate CA",
			edit: func(steps []kindPKITestStep) { steps[7].reply["issuer_id"] = kindPKITestID(108) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			steps, _ := kindPKIFixture(t)
			tt.edit(steps)
			bao, calls := serveKindPKIFixture(t, steps[:tt.step+1])
			anchors, err := bao.prepareKindPKI(t.Context(), kindPKITestToken, unifiedKindPKIProfile, false)
			if anchors != nil || err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatal("invalid PKI did not fail closed at the expected step")
			}
			if strings.Contains(err.Error(), kindPKITestToken) || strings.Contains(err.Error(), "unexpected-private-key") {
				t.Fatal("OpenBao PKI error contains a credential")
			}
			if got := calls.Load(); got != int32(tt.step+1) {
				t.Fatalf("OpenBao requests = %d, want %d", got, tt.step+1)
			}
		})
	}
}

func TestKindPKICAVerifiesPathLengthAndLifetime(t *testing.T) {
	for _, tt := range []struct {
		name    string
		certTTL time.Duration
		pathLen int
	}{
		{name: "unlimited CA delegation", certTTL: 90 * 24 * time.Hour, pathLen: -1},
		{name: "can sign another CA", certTTL: 90 * 24 * time.Hour, pathLen: 1},
		{name: "expires too soon", certTTL: 24 * time.Hour, pathLen: 0},
		{name: "expires too late", certTTL: 365 * 24 * time.Hour, pathLen: 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			key := kindPKITestKey(t)
			now := time.Now()
			cert := kindPKITestCA(t, "Iori Kind Test CA", 100, tt.pathLen, now, tt.certTTL, key, nil, key)
			if _, err := parseKindPKICA(kindPKIPublicPEM(cert), "Iori Kind Test CA", 90*24*time.Hour, 0); err == nil {
				t.Fatal("CA accepted with unexpected lifetime or path length")
			}
		})
	}
}

func serveKindPKIFixture(t *testing.T, steps []kindPKITestStep) (baoClient, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		index := int(calls.Add(1)) - 1
		if index >= len(steps) {
			t.Errorf("unexpected OpenBao request after failed or completed step")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		step := steps[index]
		if r.URL.Path != "/v1/"+step.path || r.URL.RawQuery != "" || r.Method != step.method ||
			r.Header.Get("X-Vault-Token") != kindPKITestToken || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("OpenBao step %d did not use %s /v1/%s with the initialization token", index, step.method, step.path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if step.fields != nil {
			var got map[string]any
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Errorf("invalid JSON request at %s", step.path)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if strings.HasPrefix(step.path, "sys/policies/acl/") {
				verifyKindPKITestPolicy(t, step.fields, got)
			} else {
				gotJSON, _ := json.Marshal(got)
				wantJSON, _ := json.Marshal(step.fields)
				if !bytes.Equal(gotJSON, wantJSON) {
					t.Errorf("request fields did not match OpenBao %s contract", step.path)
				}
			}
		} else if r.ContentLength != 0 {
			t.Errorf("read request for %s had an unexpected payload", step.path)
		}
		if step.reply == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"data": step.reply}); err != nil {
			t.Errorf("could not encode OpenBao fixture response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	return baoClient{origin: server.URL, http: server.Client()}, &calls
}

// These leaf roles are excluded from the base chart profile.
var kindFullOnlyTestRoles = []string{
	"controller-owner-control",
	"controller-plan-owner",
	"d5-lease-client",
	"d5-lease-server",
	"d5-manager-wal",
	"d5-mount-read",
	"d5-reference-api-client",
	"d5-reference-kaname",
	"d5-reference-server",
	"d5-reference-wal",
	"d5-signer-wal",
	"iori-controller-cnpg-audit-reader-client",
	"iori-postgres-db-order-installer",
	"iori-postgres-db-order-lease",
	"iori-postgres-db-order-lease-manager",
	"iori-postgres-db-order-qualification",
	"iori-postgres-db-order-qualification-directory",
	"iori-postgres-db-order-proxy-qualification",
	"iori-postgres-db-order-proxy-qualification-directory",
	"iori-postgres-db-order-reader",
	"iori-postgres-vault-projection-proof",
	"iori-proxy-to-database-binding-lease-client",
	"iori-proxy-to-database-data-lease-client",
	"iori-proxy-to-database-metadata-client",
	"iori-proxy-to-database-target-client",
	"iori-proxy-to-kaname-registration-client",
	"iori-controller-database-provider-server",
	"iori-controller-openbao-audit-client",
}

func kindPKIFixture(t *testing.T) ([]kindPKITestStep, map[string]string) {
	t.Helper()
	return kindPKIProfileFixture(t, fullKindPKIProfile)
}

func kindPKIProfileFixture(t *testing.T, pkiProfile kindPKIProfile) ([]kindPKITestStep, map[string]string) {
	t.Helper()
	return kindPKIInstallationFixture(t, pkiProfile, false)
}

func kindPKIInstallationFixture(t *testing.T, pkiProfile kindPKIProfile, nativeJobs bool) ([]kindPKITestStep, map[string]string) {
	t.Helper()
	now := time.Now().UTC()
	rootKey := kindPKITestKey(t)
	root := kindPKITestCA(t, "Iori Kind Root CA", 1, 1, now, 365*24*time.Hour, rootKey, nil, rootKey)
	rootPEM := kindPKIPublicPEM(root)
	anchors := map[string]string{"root.crt": rootPEM}
	post := func(path string, fields, reply map[string]any) kindPKITestStep {
		return kindPKITestStep{method: http.MethodPost, path: path, fields: fields, reply: reply}
	}
	mount := func(name, ttl string) kindPKITestStep {
		return post("sys/mounts/"+name, map[string]any{"type": "pki", "config": map[string]string{"max_lease_ttl": ttl}}, nil)
	}
	rootID := kindPKITestID(1)
	steps := []kindPKITestStep{
		mount("pki-root", "8760h0m0s"),
		post("pki-root/root/generate/internal", map[string]any{
			"common_name": "Iori Kind Root CA", "issuer_name": "kind-root", "key_type": "ec", "key_bits": 256,
			"format": "pem", "ttl": "8760h0m0s", "max_path_length": 1, "exclude_cn_from_sans": true,
		}, map[string]any{"certificate": rootPEM, "issuing_ca": rootPEM, "issuer_id": rootID, "key_id": kindPKITestID(2)}),
	}
	issuerIDs := map[string]string{}
	for i, profile := range []struct {
		name, namespace, authority, cn string
		dns, uris                      []string
	}{
		{"cnpg-webhook", "prt-cnpg", "cnpg-webhook", "", []string{"cnpg-webhook-service.prt-cnpg.svc", "cnpg-webhook-service.prt-cnpg.svc.cluster.local"}, []string{}},
		{"kyverno-admission", "prt-kyverno", "kyverno-admission", "", []string{"iori-kyverno-svc", "iori-kyverno-svc.prt-kyverno", "iori-kyverno-svc.prt-kyverno.svc", "iori-kyverno-svc.prt-kyverno.svc.cluster.local"}, []string{}},
		{"kyverno-cleanup", "prt-kyverno", "kyverno-cleanup", "", []string{"kyverno-cleanup-controller", "kyverno-cleanup-controller.prt-kyverno", "kyverno-cleanup-controller.prt-kyverno.svc", "kyverno-cleanup-controller.prt-kyverno.svc.cluster.local"}, []string{}},
		{"iori-observability-query-server", "prt-observability", "backend-servers", "", []string{"iori-observability-query.prt-observability.svc.cluster.local"}, []string{}},
		{"victoria-webhook", "prt-observability", "victoria-webhook", "", []string{"iori-victoria-operator", "iori-victoria-operator.prt-observability", "iori-victoria-operator.prt-observability.svc", "iori-victoria-operator.prt-observability.svc.cluster.local"}, []string{}},
		{"kaname-server", "prt-kaname", "kaname-server", "", []string{"kaname", "kaname-internal", "kaname-internal.prt-kaname.svc", "kaname-internal.prt-kaname.svc.cluster.local", "kaname.prt-kaname.svc", "kaname.prt-kaname.svc.cluster.local"}, []string{"spiffe://kaname.local/ns/prt-kaname/sa/kaname"}},
		{"kaname-internal", "prt-openbao", "kaname-internal", "", []string{}, []string{"spiffe://kaname.local/ns/prt-iori/sa/kacho-api-gateway"}},
		{"iori-gateway-to-kaname-login-client", "prt-iori", "kaname-login-edge", "", []string{}, []string{"spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway"}},
		{"openbao-server", "prt-openbao", "openbao-server", "", []string{"openbao", "openbao.prt-openbao.svc", "openbao.prt-openbao.svc.cluster.local"}, []string{}},
		{"kaname-bootstrap-signer", "prt-kaname", "kaname-bootstrap-signer", "kaname-bootstrap-signer", []string{}, []string{}},
		{"kaname-environment-withdrawal-receipt", "prt-kaname", "iori-signing", "kaname-environment-withdrawal-receipt", []string{}, []string{}},
		{"kaname-client", "prt-kaname", "kaname-internal", "", []string{}, []string{"spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname"}},
		{"kaname-mailbox", "prt-kaname", "kaname-server", "", []string{"kaname-mailbox", "kaname-mailbox.prt-kaname.svc", "kaname-mailbox.prt-kaname.svc.cluster.local"}, []string{}},
		{"kaname-registration-reader", "prt-iori", "kaname-internal", "", []string{}, []string{"spiffe://kaname.local/ns/prt-iori/sa/kacho-iori"}},
		{"iori-api-to-kaname-client", "prt-iori", "kaname-internal", "", []string{}, []string{"spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-api-edge"}},
		{"iori-proxy-to-kaname-client", "prt-iori", "kaname-internal", "", []string{}, []string{"spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-proxy-edge"}},
		{"iori-gateway-to-kaname-client", "prt-iori", "kaname-internal", "", []string{}, []string{"spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-gateway"}},
		{"kaname-postgres-server", "prt-kaname", "kaname-postgres", "", []string{"kaname-postgres-r", "kaname-postgres-r.prt-kaname", "kaname-postgres-r.prt-kaname.svc", "kaname-postgres-r.prt-kaname.svc.cluster.local", "kaname-postgres-ro", "kaname-postgres-ro.prt-kaname", "kaname-postgres-ro.prt-kaname.svc", "kaname-postgres-ro.prt-kaname.svc.cluster.local", "kaname-postgres-rw", "kaname-postgres-rw.prt-kaname", "kaname-postgres-rw.prt-kaname.svc", "kaname-postgres-rw.prt-kaname.svc.cluster.local"}, []string{}},
		{"kaname-postgres-replication", "prt-kaname", "kaname-postgres", "streaming_replica", []string{}, []string{}},
		{"kaname-postgres-migrator", "prt-kaname", "kaname-postgres", "kaname_migrator", []string{}, []string{}},
		{"openbao-platform-to-kaname-postgres-client", "prt-openbao", "kaname-postgres", "kaname_publication_reader", []string{}, []string{}},
		{"kaname-postgres-runtime", "prt-kaname", "kaname-postgres", "kaname_runtime", []string{}, []string{}},
		{"kaname-postgres-role-writer", "prt-kaname", "kaname-postgres", "kaname_role_writer", []string{}, []string{}},
		{"iori-postgres-server", "prt-iori", "iori-postgres", "", []string{"iori-postgres-r", "iori-postgres-r.prt-iori", "iori-postgres-r.prt-iori.svc", "iori-postgres-r.prt-iori.svc.cluster.local", "iori-postgres-ro", "iori-postgres-ro.prt-iori", "iori-postgres-ro.prt-iori.svc", "iori-postgres-ro.prt-iori.svc.cluster.local", "iori-postgres-rw", "iori-postgres-rw.prt-iori", "iori-postgres-rw.prt-iori.svc", "iori-postgres-rw.prt-iori.svc.cluster.local"}, []string{}},
		{"iori-postgres-replication", "prt-iori", "iori-postgres", "streaming_replica", []string{}, []string{}},
		{"iori-postgres-migrate", "prt-iori", "iori-postgres", "iori_migrate", []string{}, []string{}},
		{"iori-postgres-api", "prt-iori", "iori-postgres", "iori_api", []string{}, []string{}},
		{"iori-proxy-to-postgres-client", "prt-iori", "iori-postgres", "iori_proxy", []string{}, []string{}},
		{"iori-postgres-vault-projection-proof", "prt-iori", "iori-postgres", "iori_vault_projection_proof", []string{}, []string{}},
		{"iori-postgres-vault-projection-reconcile", "prt-iori", "iori-postgres", "iori_vault_projection_reconcile", []string{}, []string{}},
		{"iori-controller-to-postgres-client", "prt-iori", "iori-postgres", "iori_controller", []string{}, []string{}},
		{"iori-postgres-wal-observer", "prt-iori", "iori-postgres", "iori_wal_observer", []string{}, []string{}},
		{"iori-postgres-wal-genesis-consumer", "prt-iori", "iori-postgres", "iori_wal_genesis_consumer", []string{}, []string{}},
		{"iori-postgres-db-order-installer", "prt-iori", "iori-postgres", "iori_db_order_installer", []string{}, []string{}},
		{"iori-postgres-db-order-reader", "prt-iori", "iori-postgres", "iori_db_order_reader", []string{}, []string{}},
		{"iori-postgres-db-order-lease", "prt-iori", "iori-postgres", "iori_db_order_lease", []string{}, []string{}},
		{"iori-postgres-db-order-lease-manager", "prt-iori", "iori-postgres", "iori_db_order_lease_manager", []string{}, []string{}},
		{"iori-postgres-db-order-qualification", "prt-iori", "iori-postgres", "iori_database_qualification", []string{}, []string{}},
		{"iori-postgres-db-order-qualification-directory", "prt-iori", "iori-postgres", "iori_database_qualification_directory", []string{}, []string{}},
		{"iori-controller-cnpg-audit-reader-client", "prt-iori", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-cnpg-audit-reader"}},
		{"iori-postgres-db-order-proxy-qualification", "prt-iori", "iori-postgres", "iori_database_qualification_proxy", []string{}, []string{}},
		{"iori-postgres-db-order-proxy-qualification-directory", "prt-iori", "iori-postgres", "iori_database_qualification_proxy_directory", []string{}, []string{}},
		{"zot-server", "prt-zot", "zot-server", "", []string{"zot", "zot.prt-zot.svc", "zot.prt-zot.svc.cluster.local"}, []string{}},
		{"launch-publisher", "prt-oci-publish", "image-signing", "iori-launch-publisher-signer", []string{}, []string{}},
		{"application-publisher", "prt-oci-publish", "image-signing", "iori-application-publisher-signer", []string{}, []string{}},
		{"application-publisher-server", "prt-oci-publish", "application-publisher-server", "", []string{"application-publisher.prt-oci-publish.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/application-publisher"}},
		{"application-publisher-client", "prt-iori", "application-publisher-client", "", []string{}, []string{"spiffe://iori-kind.local/owners/application-publication-client"}},
		{"envoy-gateway", "prt-envoy", "envoy-control", "", []string{"envoy-gateway", "envoy-gateway.prt-envoy", "envoy-gateway.prt-envoy.svc", "envoy-gateway.prt-envoy.svc.cluster.local"}, []string{}},
		{"envoy", "prt-envoy", "envoy-control", "", []string{"envoy", "envoy.prt-envoy", "envoy.prt-envoy.svc", "envoy.prt-envoy.svc.cluster.local"}, []string{}},
		{"envoy-rate-limit", "prt-envoy", "envoy-control", "", []string{"envoy-rate-limit", "envoy-rate-limit.prt-envoy", "envoy-rate-limit.prt-envoy.svc", "envoy-rate-limit.prt-envoy.svc.cluster.local"}, []string{}},
		{"public-gateway", "prt-envoy", "public-gateway", "", []string{"iori-api.prt-iori.svc.cluster.local", "iori-registration-login.prt-iori.svc.cluster.local", "iori-vault-portal.prt-iori.svc.cluster.local", "kaname.prt-kaname.svc.cluster.local"}, []string{}},
		{"api-route-proof", "prt-iori", "iori-signing", "api-route-proof", []string{}, []string{}},
		{"iori-environment-withdrawal-permit", "prt-iori", "iori-signing", "iori-environment-withdrawal-permit", []string{}, []string{}},
		{"vault-projection-proof-signing", "prt-iori", "iori-signing", "vault-projection-proof-signing", []string{}, []string{}},
		{"delivery-proof", "prt-iori", "iori-signing", "delivery-proof", []string{}, []string{}},
		{"workload-owner", "prt-iori", "iori-signing", "workload-owner", []string{}, []string{}},
		{"iori-projection-proof-metadata", "prt-iori", "projection-client", "iori-projection-proof-metadata", []string{}, []string{}},
		{"iori-projection-proof-profile", "prt-iori", "projection-client", "iori-projection-proof-profile", []string{}, []string{}},
		{"iori-projection-reconcile-metadata", "prt-iori", "projection-client", "iori-projection-reconcile-metadata", []string{}, []string{}},
		{"iori-projection-reconcile-profile", "prt-iori", "projection-client", "iori-projection-reconcile-profile", []string{}, []string{}},
		{"iori-oauth-mint", "prt-openbao", "kaname-internal", "", []string{}, []string{"spiffe://kaname.local/ns/prt-kaname/sa/kacho-bootstrap-seeder"}},
		{"iori-api-server", "prt-iori", "backend-servers", "", []string{"internal-gw.prt-envoy.svc.cluster.local", "iori-api-private.prt-iori.svc.cluster.local", "iori-api-projection.prt-iori.svc.cluster.local", "iori-api.prt-iori.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/iori-api"}},
		{"iori-gateway-server", "prt-iori", "backend-servers", "", []string{"iori-gateway.prt-iori.svc.cluster.local"}, []string{}},
		{"managed-https-issuer-server", "prt-openbao", "backend-servers", "", []string{"iori-managed-https-issuer-owner.prt-openbao.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/iori-managed-https-issuer"}},
		{"iori-proxy-server", "prt-iori", "backend-servers", "", []string{"iori-registry-owner.prt-iori.svc.cluster.local", "iori-vault-projection-proof.prt-iori.svc.cluster.local", "iori-vault-route.prt-iori.svc.cluster.local", "iori-vault-workload-route.prt-iori.svc.cluster.local", "iori-wal-owner.prt-iori.svc.cluster.local", "iori-workload-delivery-owner.prt-iori.svc.cluster.local", "iori-workload-fence-readback.prt-iori.svc.cluster.local", "iori-workload-observer.prt-iori.svc.cluster.local", "iori-workload-readback.prt-iori.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/iori-proxy"}},
		{"native-admission", "prt-iori", "native-admission-server", "", []string{"iori-controller-native-create.prt-iori.svc", "iori-controller-native-create.prt-iori.svc.cluster.local"}, []string{}},
		{"iori-api-to-proxy-client", "prt-iori", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"}},
		{"d5-reference-server", "prt-iori", "backend-servers", "", []string{"iori-database-reference-owner.prt-iori.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/iori-database-reference-owner"}},
		{"d5-reference-api-client", "prt-iori", "d5-reference-client", "", []string{}, []string{"spiffe://iori-kind.local/api/database-reference"}},
		{"d5-lease-server", "prt-iori", "backend-servers", "", []string{"iori-openbao-binding-lease.prt-iori.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/iori-openbao-binding-lease"}},
		{"d5-lease-client", "prt-iori", "d5-lease-client", "", []string{}, []string{"spiffe://iori-kind.local/database-reference/lease"}},
		{"iori-proxy-to-database-binding-lease-client", "prt-iori", "d5-lease-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-database-binding-lease"}},
		{"iori-proxy-to-database-data-lease-client", "prt-iori", "d5-lease-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-database-data-lease"}},
		{"iori-proxy-to-database-metadata-client", "prt-iori", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/database-workload/verifier"}},
		{"iori-proxy-to-database-target-client", "prt-iori", "candidate-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-database-target"}},
		{"iori-proxy-to-kaname-registration-client", "prt-iori", "kaname-internal", "", []string{}, []string{"spiffe://kaname.local/ns/prt-iori/sa/kacho-iori"}},
		{"iori-controller-database-provider-server", "prt-iori", "backend-servers", "", []string{"iori-controller-native-create.prt-iori.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/iori-database-provider"}},
		{"iori-controller-openbao-audit-client", "prt-iori", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-openbao-audit"}},
		{"d5-reference-wal", "prt-iori", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-database-reference-owner"}},
		{"d5-signer-wal", "prt-iori", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-openbao-binding-lease"}},
		{"d5-manager-wal", "prt-iori", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-openbao-binding-lease-manager"}},
		{"d5-reference-kaname", "prt-iori", "kaname-internal", "", []string{}, []string{"spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-database-reference"}},
		{"d5-mount-read", "prt-iori", "d5-binding-client", "d5-mount-read", []string{}, []string{}},
		{"controller", "prt-iori", "controller-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller"}},
		{"controller-owner-control", "prt-iori", "owner-control-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-owner-control"}},
		{"controller-plan-owner", "prt-iori", "plan-owner-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-plan-owner"}},
		{"iori-controller-to-proxy-client", "prt-iori", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy"}},
		{"iori-proxy-internal-client", "prt-iori", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal"}},
		{"iori-proxy-to-api-client", "prt-iori", "candidate-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-api"}},
		{"iori-acl-controller-to-api-client", "prt-iori", "candidate-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-acl-controller-to-api"}},
		{"iori-acl-controller-to-proxy-client", "prt-iori", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-iori/sa/iori-acl-controller-to-proxy"}},
		{"openbao-platform-database-server", "prt-openbao", "backend-servers", "", []string{"openbao-platform-controller.prt-openbao.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/openbao-platform-database"}},
		{"openbao-platform-database-client", "prt-openbao", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-openbao/sa/openbao-platform-database"}},
		{"openbao-native-audit-server", "prt-openbao", "backend-servers", "", []string{"openbao-native-audit.prt-openbao.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/openbao-native-audit"}},
		{databaseOperatorFenceRole, "prt-openbao", "iori-signing", databaseOperatorFenceRole, []string{}, []string{}},
		{"iori-cnpg-audit-reader-server", "prt-cnpg", "backend-servers", "", []string{"iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/iori-cnpg-qualification-capture"}},
		{"iori-cnpg-audit-lifecycle-server", "prt-cnpg", "backend-servers", "", []string{"iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/iori-cnpg-audit-lifecycle"}},
		{"iori-cnpg-audit-events-server", "prt-cnpg", "backend-servers", "", []string{"iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local"}, []string{"spiffe://iori-kind.local/owners/iori-cnpg-audit-events"}},
		{"iori-cnpg-audit-lifecycle-client", "prt-cnpg", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/control-plane/cnpg-audit-lifecycle"}},
		{"iori-cnpg-audit-events-client", "prt-cnpg", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/kube-system/sa/kube-apiserver-audit-events"}},
		{"iori-cnpg-qualification-target-client", "prt-cnpg", "candidate-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-capture"}},
		{"iori-cnpg-qualification-wal-client", "prt-cnpg", "proxy-client", "", []string{}, []string{"spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-wal"}},
		{"iori-cnpg-qualification-postgres-client", "prt-cnpg", "iori-postgres", "iori_database_qualification_capture", []string{}, []string{}},
		{"iori-cnpg-qualification-directory-client", "prt-cnpg", "iori-postgres", "iori_database_qualification_capture_directory", []string{}, []string{}},
		{"iori-cnpg-audit-cut-signing", "prt-cnpg", "iori-signing", "iori-cnpg-audit-cut-signing", []string{}, []string{}},
		{"iori-cnpg-guard-lease-signing", "prt-cnpg", "iori-signing", "iori-cnpg-guard-lease-signing", []string{}, []string{}},
		{"iori-cnpg-qualification-capture-signing", "prt-cnpg", "iori-signing", "iori-cnpg-qualification-capture-signing", []string{}, []string{}},
		{"iori-cnpg-tenant-server", "prt-cnpg", "iori-postgres", "", []string{"iori-*-pg-rw.prt-cnpg.svc"}, []string{}},
		{"openbao-platform-to-iori-postgres-client", "prt-openbao", "iori-postgres", "openbao_platform_controller", []string{}, []string{}},
		{"iori-api-migration-approval", "prt-iori", "iori-signing", "iori-api-migration-approval", []string{}, []string{}},
		{"iori-cnpg-replication-client", "prt-cnpg", "iori-postgres", "iori-*-pg-replication", []string{}, []string{}},
		{"iori-cnpg-migration-broker-client", "prt-cnpg", "iori-postgres", "iori-*-pg-migration-broker", []string{}, []string{}},
		{"", "", "d5-binding-client", "", nil, nil},
		{"", "", "operator-client", "", nil, nil},
	} {
		if (profile.name == "openbao-platform-to-iori-postgres-client" || profile.name == "iori-api-migration-approval" || strings.Contains(profile.cn, "*")) &&
			(!nativeJobs || pkiProfile != databaseKindPKIProfile) {
			continue
		}
		if pkiProfile != databaseKindPKIProfile && (profile.name == "iori-cnpg-tenant-server" || slices.Contains(kindCNPGNativeAuditTestRoles, profile.name) || profile.name == databaseOperatorFenceRole ||
			profile.name == "openbao-platform-database-server" || profile.name == "openbao-platform-database-client" ||
			profile.name == "openbao-native-audit-server") {
			continue
		}
		if pkiProfile != fullKindPKIProfile && slices.Contains(kindFullOnlyTestRoles, profile.name) &&
			!(pkiProfile == databaseKindPKIProfile && slices.Contains(kindDatabaseTestRoles, profile.name)) {
			continue
		}
		path := "pki-" + profile.authority
		issuerName := "bao-" + profile.name
		signerID := issuerIDs[profile.authority]
		if signerID == "" {
			caName := "Iori Kind " + profile.authority + " CA"
			key := kindPKITestKey(t)
			csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: caName}}, key)
			if err != nil {
				t.Fatal(err)
			}
			csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
			cert := kindPKITestCA(t, caName, int64(i+2), 0, now, 90*24*time.Hour, key, root, rootKey)
			intermediatePEM := kindPKIPublicPEM(cert)
			anchors[profile.authority+".ca.crt"] = intermediatePEM
			caChain := []string{intermediatePEM, rootPEM}
			keyID := kindPKITestID(100 + i*5)
			signerID = kindPKITestID(103 + i*5)
			issuerIDs[profile.authority] = signerID
			parentID := kindPKITestID(104 + i*5)
			steps = append(steps,
				mount(path, "2160h0m0s"),
				post(path+"/intermediate/generate/internal", map[string]any{
					"common_name": caName, "key_type": "ec", "key_bits": 256, "format": "pem", "exclude_cn_from_sans": true,
				}, map[string]any{"csr": csr, "key_id": keyID}),
				post("pki-root/issuer/"+rootID+"/sign-intermediate", map[string]any{
					"csr": csr, "common_name": caName, "use_csr_values": false, "exclude_cn_from_sans": true,
					"format": "pem", "ttl": "2160h0m0s", "max_path_length": 0,
				}, map[string]any{"certificate": intermediatePEM, "issuing_ca": rootPEM, "ca_chain": caChain}),
				post(path+"/intermediate/set-signed", map[string]any{"certificate": intermediatePEM + rootPEM}, map[string]any{
					"imported_issuers": []string{parentID, signerID}, "imported_keys": []string{}, "existing_issuers": []string{},
					"mapping": map[string]string{parentID: "", signerID: keyID},
				}),
				post(path+"/config/issuers", map[string]any{"default": signerID, "default_follows_latest_issuer": false}, nil),
				kindPKITestStep{method: http.MethodGet, path: path + "/issuer/default", reply: map[string]any{
					"certificate": intermediatePEM, "ca_chain": caChain, "issuer_id": signerID, "key_id": keyID,
				}},
			)
			if strings.HasSuffix(profile.authority, "-postgres") || profile.namespace == "prt-kyverno" {
				anchor := kindPKITestCA(t, caName, int64(500+i), 0, now, 89*24*time.Hour, key, nil, key)
				anchorPEM := kindPKIPublicPEM(anchor)
				anchorID := kindPKITestID(500 + i)
				steps = append(steps,
					post(path+"/root/generate/existing", map[string]any{
						"common_name": caName, "key_ref": keyID, "format": "pem",
						"ttl": "2136h0m0s", "max_path_length": 0, "exclude_cn_from_sans": true,
					}, map[string]any{"certificate": anchorPEM, "issuing_ca": anchorPEM, "issuer_id": anchorID, "key_id": keyID}),
				)
				if profile.namespace == "prt-kyverno" {
					steps = append(steps, post(path+"/issuer/"+anchorID, map[string]any{
						"manual_chain": []string{anchorID}, "usage": []string{"issuing-certificates"},
					}, nil))
					steps = append(steps, kindPKITestStep{method: http.MethodGet, path: path + "/issuer/" + anchorID, reply: map[string]any{
						"usage":       "issuing-certificates,read-only",
						"certificate": anchorPEM, "ca_chain": []string{anchorPEM}, "issuer_id": anchorID, "key_id": keyID,
					}})
					signerID = anchorID
					issuerIDs[profile.authority] = anchorID
				} else {
					anchors[profile.authority+".anchor.crt"] = anchorPEM
					steps = append(steps,
						kindPKITestStep{method: http.MethodDelete, path: path + "/issuer/" + anchorID},
						kindPKITestStep{method: http.MethodGet, path: path + "/issuer/default", reply: map[string]any{
							"certificate": intermediatePEM, "ca_chain": caChain, "issuer_id": signerID, "key_id": keyID,
						}},
					)
				}
			}
		}
		if profile.name == "" {
			continue
		}
		server := len(profile.dns) != 0
		dbUser := !server && strings.HasSuffix(profile.authority, "-postgres")
		keyType, keyBits := "ec", 256
		if profile.authority == "iori-signing" {
			keyType, keyBits = "ed25519", 0
		} else if profile.name == "victoria-webhook" {
			keyType, keyBits = "rsa", 2048
		}
		domains := profile.dns
		if profile.cn != "" {
			domains = []string{profile.cn}
		}
		steps = append(steps,
			post(path+"/roles/"+profile.name, map[string]any{
				"issuer_ref": signerID, "ttl": "24h", "max_ttl": "24h", "key_type": keyType, "key_bits": keyBits,
				"key_usage": []string{"DigitalSignature"}, "require_cn": profile.cn != "", "use_csr_common_name": false, "use_csr_sans": false,
				"allow_any_name": false, "allow_localhost": false, "allow_token_displayname": false, "allow_bare_domains": len(domains) > 0,
				"allowed_domains": domains, "allowed_domains_template": false, "allow_subdomains": false, "allow_glob_domains": profile.name == "iori-cnpg-tenant-server" || strings.Contains(profile.cn, "*"),
				"allow_wildcard_certificates": false, "enforce_hostnames": !dbUser, "allow_ip_sans": profile.name == "zot-server", "allowed_uri_sans": profile.uris,
				"allowed_uri_sans_template": false, "allowed_other_sans": []string{}, "server_flag": server, "client_flag": profile.authority == "envoy-control" || !server && (len(profile.uris) != 0 || dbUser || profile.authority == "projection-client" || profile.authority == "d5-binding-client"),
				"code_signing_flag": profile.authority == "image-signing", "email_protection_flag": false, "basic_constraints_valid_for_non_ca": true, "generate_lease": false,
				"not_before_bound": "forbid", "not_after_bound": "forbid",
			}, nil),
			post("sys/policies/acl/"+issuerName, map[string]any{
				"sign": path + "/sign/" + profile.name, "dns": profile.dns, "uris": profile.uris, "cn": profile.cn,
			}, nil),
			post("auth/k8s-kind/role/"+issuerName, map[string]any{
				"bound_service_account_names": []string{issuerName}, "bound_service_account_namespaces": []string{profile.namespace},
				"audience": "vault://" + profile.namespace + "/" + issuerName, "token_policies": []string{issuerName},
				"token_type": "batch", "token_ttl": "1m", "token_max_ttl": "1m", "token_no_default_policy": true,
			}, nil),
		)
	}
	// The OpenBao API fixtures retain PEM line endings. A single-PEM
	// trust-manager target has no trailing line break.
	for key, value := range anchors {
		anchors[key] = strings.TrimSuffix(value, "\n")
	}
	return steps, anchors
}

func verifyKindPKITestPolicy(t *testing.T, fixture, request map[string]any) {
	t.Helper()
	type aclRule struct {
		Capabilities []string            `json:"capabilities"`
		Required     []string            `json:"required_parameters"`
		Allowed      map[string][]string `json:"allowed_parameters"`
	}
	var acl struct {
		Paths map[string]aclRule `json:"path"`
	}
	policy, ok := request["policy"].(string)
	dec := json.NewDecoder(strings.NewReader(policy))
	dec.DisallowUnknownFields()
	if !ok || len(request) != 1 || dec.Decode(&acl) != nil || len(acl.Paths) != 2 {
		t.Error("invalid minimal Issuer ACL")
		return
	}
	health := acl.Paths["sys/health"]
	if !slices.Equal(health.Capabilities, []string{"read"}) || len(health.Required) != 0 || len(health.Allowed) != 0 {
		t.Error("Issuer health access exceeded read")
	}
	sign := acl.Paths[fixture["sign"].(string)]
	if !slices.Equal(sign.Capabilities, []string{"update"}) {
		t.Error("Issuer signing access differed from update")
	}
	want := map[string][]string{"csr": {}, "ttl": {}, "common_name": {""}, "ip_sans": {""}, "exclude_cn_from_sans": {"true"}}
	dns, uris := fixture["dns"].([]string), fixture["uris"].([]string)
	required := []string{"csr"}
	want["alt_names"] = []string{strings.Join(dns, ",")}
	if fixture["sign"] == "pki-iori-postgres/sign/iori-cnpg-tenant-server" {
		want["alt_names"] = []string{"*-pg-rw.prt-cnpg.svc"}
	}
	want["uri_sans"] = []string{strings.Join(uris, ",")}
	if len(dns) != 0 {
		required = append(required, "alt_names")
	}
	if len(uris) != 0 {
		required = append(required, "uri_sans")
	}
	if fixture["sign"] == "pki-zot-server/sign/zot-server" {
		required = append(required, "ip_sans")
		want["ip_sans"] = []string{"10.96.0.50"}
	}
	if cn := fixture["cn"].(string); cn != "" {
		required = append(required, "common_name", "exclude_cn_from_sans")
		want["common_name"] = []string{cn}
		if strings.Contains(cn, "*") {
			want["common_name"] = []string{strings.TrimPrefix(cn, "iori-")}
		}
	}
	for _, values := range want {
		slices.Sort(values)
	}
	for _, values := range sign.Allowed {
		slices.Sort(values)
	}
	if !slices.Equal(sign.Required, required) || !reflect.DeepEqual(sign.Allowed, want) {
		t.Error("Issuer signing ACL did not enforce the exact cert-manager request fields and names")
	}
}

func kindPKITestCA(t *testing.T, name string, serial int64, pathLen int, now time.Time, ttl time.Duration,
	key *ecdsa.PrivateKey, parent *x509.Certificate, signer *ecdsa.PrivateKey,
) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-30 * time.Second), NotAfter: now.Add(ttl),
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func kindPKITestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func kindPKIPublicPEM(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

func kindPKITestID(n int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
}
