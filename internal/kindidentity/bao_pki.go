// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	kindPKIRootMount       = "pki-root"
	kindPKIRootName        = "Iori Kind Root CA"
	kindPKIRootTTL         = 365 * 24 * time.Hour
	kindPKICATTL           = 90 * 24 * time.Hour
	kindSameKeyAnchorTTL   = kindPKICATTL - 24*time.Hour
	kindPKILeafTTL         = "24h"
	kindPublisherNamespace = "prt-oci-publish"
	kindPublisherClient    = "application-publisher-client"
	kindD5BindingClientCA  = "d5-binding-client"
	kindOperatorAuthority  = "operator-client"
)

type kindPKIRole struct {
	name, namespace, authority string
	dns                        []string
	uri, commonName            string
	databaseUser               bool
	databaseClientSuffix       string
	ip                         string
	dualTLS                    bool
	ed25519                    bool
	proofCertificate           bool
	codeSigning                bool
	d5Pin                      bool
	// The pinned Victoria webhook uses an RSA-2048 serving key.
	operatorRSA bool
}

var kindLaunchPublisherRole = kindPKIRole{
	name: "launch-publisher", namespace: kindPublisherNamespace, authority: "image-signing",
	commonName: "iori-launch-publisher-signer", codeSigning: true,
}

var kindApplicationPublisherRole = kindPKIRole{
	name: "application-publisher", namespace: kindPublisherNamespace, authority: "image-signing",
	commonName: "iori-application-publisher-signer", codeSigning: true,
}

var kindPKIRoles = [...]kindPKIRole{
	{name: "cnpg-webhook", namespace: "prt-cnpg", authority: "cnpg-webhook", dns: []string{"cnpg-webhook-service.prt-cnpg.svc", "cnpg-webhook-service.prt-cnpg.svc.cluster.local"}},
	{name: "kyverno-admission", namespace: "prt-kyverno", authority: "kyverno-admission", dns: []string{"iori-kyverno-svc", "iori-kyverno-svc.prt-kyverno", "iori-kyverno-svc.prt-kyverno.svc", "iori-kyverno-svc.prt-kyverno.svc.cluster.local"}},
	{name: "kyverno-cleanup", namespace: "prt-kyverno", authority: "kyverno-cleanup", dns: []string{"kyverno-cleanup-controller", "kyverno-cleanup-controller.prt-kyverno", "kyverno-cleanup-controller.prt-kyverno.svc", "kyverno-cleanup-controller.prt-kyverno.svc.cluster.local"}},
	{name: "victoria-logs-server", namespace: "prt-observability", authority: "backend-servers", dns: []string{"vlsingle-iori-observability.prt-observability.svc"}},
	{name: "victoria-metrics-server", namespace: "prt-observability", authority: "backend-servers", dns: []string{"vmsingle-iori-observability.prt-observability.svc"}},
	{name: "victoria-webhook", namespace: "prt-observability", authority: "victoria-webhook", dns: []string{"iori-victoria-operator", "iori-victoria-operator.prt-observability", "iori-victoria-operator.prt-observability.svc", "iori-victoria-operator.prt-observability.svc.cluster.local"}, operatorRSA: true},
	{name: "kaname-server", namespace: "prt-kaname", authority: "kaname-server", dns: []string{"kaname", "kaname-internal", "kaname-internal.prt-kaname.svc", "kaname-internal.prt-kaname.svc.cluster.local", "kaname.prt-kaname.svc", "kaname.prt-kaname.svc.cluster.local"}, uri: "spiffe://kaname.local/ns/prt-kaname/sa/kaname"},
	{name: "kaname-internal", namespace: "prt-openbao", authority: "kaname-internal", uri: "spiffe://kaname.local/ns/prt-iori/sa/kacho-api-gateway"},
	// Kaname's login peer uses a fixed logical URI. The signing role and Secret
	// belong to the Iori gateway's namespace.
	{name: "iori-gateway-to-kaname-login-client", namespace: "prt-iori", authority: "kaname-login-edge", uri: "spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway"},
	{name: "openbao-server", namespace: "prt-openbao", authority: "openbao-server", dns: []string{"openbao", "openbao.prt-openbao.svc", "openbao.prt-openbao.svc.cluster.local"}},
	{name: "kaname-bootstrap-signer", namespace: "prt-kaname", authority: "kaname-bootstrap-signer", commonName: "kaname-bootstrap-signer"},
	{name: "kaname-environment-withdrawal-receipt", namespace: "prt-kaname", authority: "iori-signing", commonName: "kaname-environment-withdrawal-receipt", ed25519: true, proofCertificate: true},
	{name: "kaname-client", namespace: "prt-kaname", authority: "kaname-internal", uri: "spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname"},
	{name: "kaname-mailbox", namespace: "prt-kaname", authority: "kaname-server", dns: []string{"kaname-mailbox", "kaname-mailbox.prt-kaname.svc", "kaname-mailbox.prt-kaname.svc.cluster.local"}},
	{name: "kaname-registration-reader", namespace: "prt-iori", authority: "kaname-internal", uri: "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori"},
	{name: "iori-api-to-kaname-client", namespace: "prt-iori", authority: "kaname-internal", uri: "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-api-edge"},
	{name: "iori-proxy-to-kaname-client", namespace: "prt-iori", authority: "kaname-internal", uri: "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-proxy-edge"},
	{name: "iori-gateway-to-kaname-client", namespace: "prt-iori", authority: "kaname-internal", uri: "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-gateway"},
	{name: "kaname-postgres-server", namespace: "prt-kaname", authority: "kaname-postgres", dns: []string{"kaname-postgres-r", "kaname-postgres-r.prt-kaname", "kaname-postgres-r.prt-kaname.svc", "kaname-postgres-r.prt-kaname.svc.cluster.local", "kaname-postgres-ro", "kaname-postgres-ro.prt-kaname", "kaname-postgres-ro.prt-kaname.svc", "kaname-postgres-ro.prt-kaname.svc.cluster.local", "kaname-postgres-rw", "kaname-postgres-rw.prt-kaname", "kaname-postgres-rw.prt-kaname.svc", "kaname-postgres-rw.prt-kaname.svc.cluster.local"}},
	{name: "kaname-postgres-replication", namespace: "prt-kaname", authority: "kaname-postgres", commonName: "streaming_replica", databaseUser: true},
	{name: "kaname-postgres-migrator", namespace: "prt-kaname", authority: "kaname-postgres", commonName: "kaname_migrator", databaseUser: true},
	{name: "openbao-platform-to-kaname-postgres-client", namespace: "prt-openbao", authority: "kaname-postgres", commonName: "kaname_publication_reader", databaseUser: true},
	{name: "kaname-postgres-runtime", namespace: "prt-kaname", authority: "kaname-postgres", commonName: "kaname_runtime", databaseUser: true},
	{name: "kaname-postgres-role-writer", namespace: "prt-kaname", authority: "kaname-postgres", commonName: "kaname_role_writer", databaseUser: true},
	{name: "iori-postgres-server", namespace: "prt-iori", authority: "iori-postgres", dns: []string{"iori-postgres-r", "iori-postgres-r.prt-iori", "iori-postgres-r.prt-iori.svc", "iori-postgres-r.prt-iori.svc.cluster.local", "iori-postgres-ro", "iori-postgres-ro.prt-iori", "iori-postgres-ro.prt-iori.svc", "iori-postgres-ro.prt-iori.svc.cluster.local", "iori-postgres-rw", "iori-postgres-rw.prt-iori", "iori-postgres-rw.prt-iori.svc", "iori-postgres-rw.prt-iori.svc.cluster.local"}},
	{name: "iori-postgres-replication", namespace: "prt-iori", authority: "iori-postgres", commonName: "streaming_replica", databaseUser: true},
	{name: "iori-postgres-migrate", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_migrate", databaseUser: true},
	{name: "iori-postgres-api", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_api", databaseUser: true},
	{name: "iori-proxy-to-postgres-client", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_proxy", databaseUser: true},
	{name: "iori-postgres-vault-projection-proof", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_vault_projection_proof", databaseUser: true},
	{name: "iori-postgres-vault-projection-reconcile", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_vault_projection_reconcile", databaseUser: true},
	{name: "iori-controller-to-postgres-client", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_controller", databaseUser: true},
	{name: "iori-postgres-wal-observer", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_wal_observer", databaseUser: true},
	{name: "iori-postgres-wal-genesis-consumer", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_wal_genesis_consumer", databaseUser: true},
	{name: "iori-postgres-db-order-reader", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_db_order_reader", databaseUser: true},
	{name: "iori-postgres-db-order-lease", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_db_order_lease", databaseUser: true},
	{name: "iori-postgres-db-order-lease-manager", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_db_order_lease_manager", databaseUser: true},
	{name: "iori-postgres-db-order-qualification", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_database_qualification", databaseUser: true},
	{name: "iori-postgres-db-order-qualification-directory", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_database_qualification_directory", databaseUser: true},
	{name: cnpgAuditReaderClientName, namespace: "prt-iori", authority: "proxy-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-cnpg-audit-reader", d5Pin: true},
	{name: "iori-postgres-db-order-proxy-qualification", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_database_qualification_proxy", databaseUser: true},
	{name: "iori-postgres-db-order-proxy-qualification-directory", namespace: "prt-iori", authority: "iori-postgres", commonName: "iori_database_qualification_proxy_directory", databaseUser: true},
	{name: "zot-server", namespace: "prt-zot", authority: "zot-server", dns: []string{"zot", "zot.prt-zot.svc", "zot.prt-zot.svc.cluster.local"}, ip: "10.96.0.50"},
	kindLaunchPublisherRole,
	kindApplicationPublisherRole,
	{name: kindPublisherClient, namespace: kindPublisherNamespace, authority: kindPublisherClient, uri: "spiffe://iori-kind.local/owners/application-publication-client"},
	{name: "envoy-gateway", namespace: "prt-envoy", authority: "envoy-control", dns: []string{"envoy-gateway", "envoy-gateway.prt-envoy", "envoy-gateway.prt-envoy.svc", "envoy-gateway.prt-envoy.svc.cluster.local"}, dualTLS: true},
	{name: "envoy", namespace: "prt-envoy", authority: "envoy-control", dns: []string{"envoy", "envoy.prt-envoy", "envoy.prt-envoy.svc", "envoy.prt-envoy.svc.cluster.local"}, dualTLS: true},
	{name: "envoy-rate-limit", namespace: "prt-envoy", authority: "envoy-control", dns: []string{"envoy-rate-limit", "envoy-rate-limit.prt-envoy", "envoy-rate-limit.prt-envoy.svc", "envoy-rate-limit.prt-envoy.svc.cluster.local"}, dualTLS: true},
	{name: "public-gateway", namespace: "prt-envoy", authority: "public-gateway", dns: []string{"iori-api.prt-iori.svc.cluster.local", "iori-registration-login.prt-iori.svc.cluster.local", "iori-vault-portal.prt-iori.svc.cluster.local", "kaname.prt-kaname.svc.cluster.local"}},
	{name: "api-route-proof", namespace: "prt-iori", authority: "iori-signing", commonName: "api-route-proof", ed25519: true},
	{name: "iori-environment-withdrawal-permit", namespace: "prt-iori", authority: "iori-signing", commonName: "iori-environment-withdrawal-permit", ed25519: true, proofCertificate: true},
	{name: "vault-projection-proof-signing", namespace: "prt-iori", authority: "iori-signing", commonName: "vault-projection-proof-signing", ed25519: true},
	{name: "delivery-proof", namespace: "prt-iori", authority: "iori-signing", commonName: "delivery-proof", ed25519: true},
	{name: "workload-owner", namespace: "prt-iori", authority: "iori-signing", commonName: "workload-owner", ed25519: true},
	{name: "iori-projection-proof-metadata", namespace: "prt-iori", authority: "projection-client", commonName: "iori-projection-proof-metadata"},
	{name: "iori-projection-proof-profile", namespace: "prt-iori", authority: "projection-client", commonName: "iori-projection-proof-profile"},
	{name: "iori-projection-reconcile-metadata", namespace: "prt-iori", authority: "projection-client", commonName: "iori-projection-reconcile-metadata"},
	{name: "iori-projection-reconcile-profile", namespace: "prt-iori", authority: "projection-client", commonName: "iori-projection-reconcile-profile"},
	{name: "iori-oauth-mint", namespace: "prt-openbao", authority: "kaname-internal", uri: "spiffe://kaname.local/ns/prt-kaname/sa/kacho-bootstrap-seeder"},
	{name: "iori-api-server", namespace: "prt-iori", authority: "backend-servers", dns: []string{"internal-gw.prt-envoy.svc.cluster.local", "iori-api-private.prt-iori.svc.cluster.local", "iori-api-projection.prt-iori.svc.cluster.local", "iori-api.prt-iori.svc.cluster.local"}, uri: "spiffe://iori-kind.local/owners/iori-api"},
	{name: "iori-gateway-server", namespace: "prt-iori", authority: "backend-servers", dns: []string{"iori-gateway.prt-iori.svc.cluster.local"}},
	{name: "managed-https-issuer-client", namespace: "prt-openbao", authority: "controller-client", uri: "spiffe://iori-kind.local/owners/iori-managed-https-issuer"},
	{name: "iori-proxy-server", namespace: "prt-iori", authority: "backend-servers", dns: []string{"iori-registry-owner.prt-iori.svc.cluster.local", "iori-vault-projection-proof.prt-iori.svc.cluster.local", "iori-vault-route.prt-iori.svc.cluster.local", "iori-vault-workload-route.prt-iori.svc.cluster.local", "iori-wal-owner.prt-iori.svc.cluster.local", "iori-workload-delivery-owner.prt-iori.svc.cluster.local", "iori-workload-fence-readback.prt-iori.svc.cluster.local", "iori-workload-observer.prt-iori.svc.cluster.local", "iori-workload-readback.prt-iori.svc.cluster.local"}, uri: "spiffe://iori-kind.local/owners/iori-proxy"},
	{name: "native-admission", namespace: "prt-iori", authority: "native-admission-server", dns: []string{"iori-controller-native-create.prt-iori.svc", "iori-controller-native-create.prt-iori.svc.cluster.local"}},
	{name: "iori-api-to-proxy-client", namespace: "prt-iori", authority: "proxy-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"},
	{name: "d5-lease-server", namespace: "prt-iori", authority: "backend-servers", dns: []string{"iori-openbao-binding-lease.prt-iori.svc.cluster.local"}, uri: "spiffe://iori-kind.local/owners/iori-openbao-binding-lease", d5Pin: true},
	{name: "iori-proxy-to-database-binding-lease-client", namespace: "prt-iori", authority: "d5-lease-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-database-binding-lease", d5Pin: true},
	{name: "iori-proxy-to-database-data-lease-client", namespace: "prt-iori", authority: "d5-lease-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-database-data-lease", d5Pin: true},
	{name: "iori-proxy-to-database-metadata-client", namespace: "prt-iori", authority: "proxy-client", uri: "spiffe://iori-kind.local/database-workload/verifier", d5Pin: true},
	{name: "iori-proxy-to-database-target-client", namespace: "prt-iori", authority: "candidate-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-database-target"},
	{name: "iori-proxy-to-kaname-registration-client", namespace: "prt-iori", authority: "kaname-internal", uri: "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori"},
	{name: "iori-controller-database-provider-server", namespace: "prt-iori", authority: "backend-servers", dns: []string{"iori-controller-native-create.prt-iori.svc.cluster.local"}, uri: "spiffe://iori-kind.local/owners/iori-database-provider", d5Pin: true},
	{name: databaseAuditClientName, namespace: "prt-iori", authority: "proxy-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-openbao-audit", d5Pin: true},
	{name: "d5-signer-wal", namespace: "prt-iori", authority: "proxy-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-openbao-binding-lease", d5Pin: true},
	{name: "d5-reference-kaname", namespace: "prt-iori", authority: "kaname-internal", uri: "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-database-reference"},
	{name: "controller", namespace: "prt-iori", authority: "controller-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller"},
	{name: "controller-owner-control", namespace: "prt-iori", authority: "owner-control-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-owner-control"},
	{name: "controller-plan-owner", namespace: "prt-iori", authority: "plan-owner-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-plan-owner"},
	{name: "iori-controller-to-proxy-client", namespace: "prt-iori", authority: "proxy-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy"},
	{name: "iori-proxy-internal-client", namespace: "prt-iori", authority: "proxy-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal"},
	{name: "iori-proxy-to-api-client", namespace: "prt-iori", authority: "candidate-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-api"},
	{name: "iori-acl-controller-to-api-client", namespace: "prt-iori", authority: "candidate-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-acl-controller-to-api"},
	{name: "iori-acl-controller-to-proxy-client", namespace: "prt-iori", authority: "proxy-client", uri: "spiffe://iori-kind.local/ns/prt-iori/sa/iori-acl-controller-to-proxy"},
}

const (
	ioriBaseCertificateProfile     = "iori-base"
	ioriDatabaseCertificateProfile = "iori-database"
	ioriCertificateProfileEnv      = "IORI_CERTIFICATE_PROFILE"
	trustManagerProfileAnnotation  = "iori.pro-robotech.io/certificate-profile"
)

var ioriBaseCertificateRoles = [...]string{
	"api-route-proof",
	"controller",
	"delivery-proof",
	"iori-acl-controller-to-api-client",
	"iori-acl-controller-to-proxy-client",
	"iori-api-server",
	"iori-api-to-kaname-client",
	"iori-api-to-proxy-client",
	"iori-controller-to-postgres-client",
	"iori-controller-to-proxy-client",
	"iori-environment-withdrawal-permit",
	"iori-gateway-server",
	"iori-gateway-to-kaname-client",
	"iori-gateway-to-kaname-login-client",
	"iori-postgres-api",
	"iori-postgres-migrate",
	"iori-postgres-replication",
	"iori-postgres-server",
	"iori-postgres-vault-projection-reconcile",
	"iori-postgres-wal-genesis-consumer",
	"iori-postgres-wal-observer",
	"iori-projection-proof-metadata",
	"iori-projection-proof-profile",
	"iori-projection-reconcile-metadata",
	"iori-projection-reconcile-profile",
	"iori-proxy-internal-client",
	"iori-proxy-server",
	"iori-proxy-to-api-client",
	"iori-proxy-to-kaname-client",
	"iori-proxy-to-postgres-client",
	"kaname-registration-reader",
	"native-admission",
	"vault-projection-proof-signing",
	"workload-owner",
}

var ioriDatabaseAdditionalCertificateRoles = [...]string{
	databaseOperatorFenceRole,
	"d5-lease-server",
	"d5-reference-kaname",
	"d5-signer-wal",
	"iori-controller-cnpg-audit-reader-client",
	"iori-controller-database-provider-server",
	databaseAuditClientName,
	"iori-postgres-db-order-lease",
	"iori-postgres-db-order-lease-manager",
	"iori-postgres-db-order-reader",
	"iori-postgres-db-order-qualification",
	"iori-postgres-db-order-qualification-directory",
	"iori-postgres-db-order-proxy-qualification",
	"iori-proxy-to-database-binding-lease-client",
	"iori-proxy-to-database-data-lease-client",
	"iori-proxy-to-database-metadata-client",
	"iori-proxy-to-database-target-client",
	"iori-proxy-to-kaname-registration-client",
}

type kindPKIProfile uint8

const (
	fullKindPKIProfile kindPKIProfile = iota
	baseKindPKIProfile
	databaseKindPKIProfile

	// The unified installation selects iori-base for prt-iori and the
	// full certificate inventory for the other platform namespaces.
	unifiedKindPKIProfile = baseKindPKIProfile
)

func (profile kindPKIProfile) roles() []kindPKIRole {
	if profile == fullKindPKIProfile {
		return kindPKIRoles[:]
	}
	var roles []kindPKIRole
	for _, role := range kindPKIRoles {
		if role.namespace != "prt-iori" || slices.Contains(ioriBaseCertificateRoles[:], role.name) ||
			(profile == databaseKindPKIProfile && slices.Contains(ioriDatabaseAdditionalCertificateRoles[:], role.name)) {
			roles = append(roles, role)
		}
	}
	if profile == databaseKindPKIProfile {
		roles = append(roles, databaseV2EndpointRoles[:]...)
		roles = append(roles, databaseOperatorFenceSigningRole)
		roles = append(roles, kindCNPGNativeAuditPKIRoles[:]...)
		roles = append(roles, kindPKIRole{name: cnpgTenantServerRole, namespace: "prt-cnpg", authority: "iori-postgres",
			dns: []string{"iori-*" + cnpgTenantServerSuffix}})
	}
	return roles
}

func (profile kindPKIProfile) authorities() []string {
	var result []string
	seen := map[string]bool{}
	for _, role := range profile.roles() {
		if !seen[role.authority] {
			result = append(result, role.authority)
			seen[role.authority] = true
		}
	}
	// Database publication enrollment uses this intermediate for dynamic issuance.
	if !seen[kindD5BindingClientCA] {
		result = append(result, kindD5BindingClientCA)
	}
	return append(result, kindOperatorAuthority)
}

type kindPKIResponse[T any] struct {
	Data T `json:"data"`
}

type kindPKIIssuerData struct {
	Certificate string          `json:"certificate"`
	IssuingCA   string          `json:"issuing_ca"`
	Chain       []string        `json:"ca_chain"`
	Usage       string          `json:"usage"`
	IssuerID    string          `json:"issuer_id"`
	KeyID       string          `json:"key_id"`
	PrivateKey  json.RawMessage `json:"private_key"`
}

// prepareKindPKI is part of first initialization, while the initial system
// token is still available. It returns only the verified public trust anchors.
func (b baoClient) prepareKindPKI(ctx context.Context, token string, profile kindPKIProfile, nativeJobs bool) (map[string]string, error) {
	if err := b.mountKindPKI(ctx, token, kindPKIRootMount, kindPKIRootTTL); err != nil {
		return nil, err
	}
	var rootResponse kindPKIResponse[kindPKIIssuerData]
	if err := b.writeKindPKI(ctx, token, kindPKIRootMount+"/root/generate/internal", map[string]any{
		"common_name": kindPKIRootName, "issuer_name": "kind-root", "key_type": "ec", "key_bits": 256,
		"format": "pem", "ttl": kindPKIRootTTL.String(), "max_path_length": 1, "exclude_cn_from_sans": true,
	}, &rootResponse); err != nil {
		return nil, err
	}
	root := rootResponse.Data
	defer clear(root.PrivateKey)
	rootCA, err := parseKindPKICA(root.Certificate, kindPKIRootName, kindPKIRootTTL, 1)
	if err != nil || len(root.PrivateKey) != 0 || !entityID.MatchString(root.IssuerID) || !entityID.MatchString(root.KeyID) ||
		!sameKindPKICert(root.IssuingCA, rootCA) || !bytes.Equal(rootCA.RawIssuer, rootCA.RawSubject) || rootCA.CheckSignatureFrom(rootCA) != nil {
		return nil, errors.New("invalid OpenBao Kind root CA")
	}

	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootCA.Raw}))
	anchors := map[string]string{"root.crt": rootPEM}
	keys := map[[sha256.Size]byte]bool{sha256.Sum256(rootCA.RawSubjectPublicKeyInfo): true}
	issuers := make(map[string]string)
	for _, role := range profile.installationRoles(nativeJobs) {
		mount := "pki-" + role.authority
		if id := issuers[role.authority]; id != "" {
			if err := b.configureKindPKILeaf(ctx, token, mount, role, id); err != nil {
				return nil, err
			}
			continue
		}
		if err := b.mountKindPKI(ctx, token, mount, kindPKICATTL); err != nil {
			return nil, err
		}
		intermediate, err := b.prepareKindIntermediate(ctx, token, mount, root.IssuerID, rootCA, rootPEM, keys)
		if err != nil {
			return nil, fmt.Errorf("OpenBao Kind %s: %w", role.name, err)
		}
		if isDatabaseIssuer(role.authority) {
			anchors[role.authority+".anchor.crt"], err = b.databaseAnchor(ctx, token, mount, intermediate, rootCA)
			if err != nil {
				return nil, fmt.Errorf("OpenBao Kind %s: %w", role.name, err)
			}
		}
		signer := intermediate.IssuerID
		if kyvernoLeafOnly(role) {
			signer, err = b.kyvernoLeafIssuer(ctx, token, mount, intermediate, rootCA)
			if err != nil {
				return nil, fmt.Errorf("OpenBao Kind %s: %w", role.name, err)
			}
		}
		if err := b.configureKindPKILeaf(ctx, token, mount, role, signer); err != nil {
			return nil, err
		}
		anchors[role.authority+".ca.crt"] = intermediate.Certificate
		issuers[role.authority] = signer
	}
	// The operator trust and any D5 authority with no static leaf need only
	// their intermediates at bootstrap. Database signing grants are installed
	// for confirmed publications later.
	for _, authority := range profile.authorities() {
		if issuers[authority] != "" {
			continue
		}
		mount := "pki-" + authority
		if err := b.mountKindPKI(ctx, token, mount, kindPKICATTL); err != nil {
			return nil, err
		}
		intermediate, err := b.prepareKindIntermediate(ctx, token, mount, root.IssuerID, rootCA, rootPEM, keys)
		if err != nil {
			return nil, fmt.Errorf("OpenBao Kind %s trust: %w", authority, err)
		}
		anchors[authority+".ca.crt"] = intermediate.Certificate
	}

	// A single-certificate Bundle in trust-manager v0.26.0 ends exactly
	// at the PEM footer. Use those same bytes for JWT configuration, the
	// immutable source and the receipt. Keep OpenBao's own PEM chains intact.
	for key, value := range anchors {
		anchors[key] = strings.TrimSuffix(value, "\n")
	}
	return anchors, nil
}

func (b baoClient) mountKindPKI(ctx context.Context, token, mount string, ttl time.Duration) error {
	return b.writeKindPKI(ctx, token, "sys/mounts/"+mount, map[string]any{
		"type": "pki", "config": map[string]string{"max_lease_ttl": ttl.String()},
	}, nil)
}

func (b baoClient) prepareKindIntermediate(
	ctx context.Context, token, mount, rootID string, root *x509.Certificate, rootPEM string, keys map[[sha256.Size]byte]bool,
) (kindPKIIssuerData, error) {
	name := "Iori Kind " + strings.TrimPrefix(mount, "pki-") + " CA"
	return b.prepareKindIntermediateAt(ctx, token, mount, name, rootID, root, rootPEM, keys, "")
}

func (b baoClient) prepareKindIntermediateAt(
	ctx context.Context, token, mount, name, rootID string, root *x509.Certificate, rootPEM string, keys map[[sha256.Size]byte]bool, dnsConstraint string,
) (kindPKIIssuerData, error) {
	var generated kindPKIResponse[struct {
		CSR        string          `json:"csr"`
		KeyID      string          `json:"key_id"`
		PrivateKey json.RawMessage `json:"private_key"`
	}]
	if err := b.writeKindPKI(ctx, token, mount+"/intermediate/generate/internal", map[string]any{
		"common_name": name, "key_type": "ec", "key_bits": 256, "format": "pem", "exclude_cn_from_sans": true,
	}, &generated); err != nil {
		return kindPKIIssuerData{}, err
	}
	defer clear(generated.Data.PrivateKey)
	csrDER := decodeKindPKIPEM(generated.Data.CSR, "CERTIFICATE REQUEST")
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || len(generated.Data.PrivateKey) != 0 || !entityID.MatchString(generated.Data.KeyID) ||
		!kindPKISubject(csr.RawSubject, name) || len(csr.Extensions) != 0 || !kindPKIP256(csr.PublicKey) || csr.CheckSignature() != nil {
		return kindPKIIssuerData{}, errors.New("invalid intermediate CA certificate request")
	}
	keyHash := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
	if keys[keyHash] {
		return kindPKIIssuerData{}, errors.New("reused intermediate CA key")
	}

	var signed kindPKIResponse[kindPKIIssuerData]
	path := kindPKIRootMount + "/issuer/" + rootID + "/sign-intermediate"
	fields := map[string]any{
		"csr": generated.Data.CSR, "common_name": name, "use_csr_values": false, "exclude_cn_from_sans": true,
		"format": "pem", "ttl": kindPKICATTL.String(), "max_path_length": 0,
	}
	if dnsConstraint != "" {
		fields["permitted_dns_domains"] = []string{dnsConstraint}
	}
	if err := b.writeKindPKI(ctx, token, path, fields, &signed); err != nil {
		return kindPKIIssuerData{}, err
	}
	defer clear(signed.Data.PrivateKey)
	cert, err := parseKindPKICA(signed.Data.Certificate, name, kindPKICATTL, 0)
	if err != nil || len(signed.Data.PrivateKey) != 0 || !bytes.Equal(cert.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) ||
		(dnsConstraint != "" && !kindRouteIssuerDNSConstraint(cert, dnsConstraint)) ||
		!bytes.Equal(cert.RawIssuer, root.RawSubject) || !bytes.Equal(cert.AuthorityKeyId, root.SubjectKeyId) ||
		cert.NotBefore.Before(root.NotBefore) || !cert.NotAfter.Before(root.NotAfter) || cert.CheckSignatureFrom(root) != nil ||
		!sameKindPKICert(signed.Data.IssuingCA, root) || !kindPKIChain(signed.Data.Chain, cert, root) {
		return kindPKIIssuerData{}, errors.New("invalid signed intermediate CA certificate")
	}

	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	var imported kindPKIResponse[struct {
		IssuerIDs       []string          `json:"imported_issuers"`
		ImportedKeys    []string          `json:"imported_keys"`
		ExistingIssuers []string          `json:"existing_issuers"`
		Mapping         map[string]string `json:"mapping"`
	}]
	if err := b.writeKindPKI(ctx, token, mount+"/intermediate/set-signed", map[string]any{
		"certificate": certPEM + rootPEM,
	}, &imported); err != nil {
		return kindPKIIssuerData{}, err
	}
	importData := imported.Data
	if len(importData.IssuerIDs) != 2 || len(importData.Mapping) != 2 || len(importData.ImportedKeys) != 0 || len(importData.ExistingIssuers) != 0 {
		return kindPKIIssuerData{}, errors.New("unexpected intermediate CA import result")
	}
	var issuerID string
	for _, id := range importData.IssuerIDs {
		keyID, exists := importData.Mapping[id]
		if !entityID.MatchString(id) || !exists || (keyID != "" && keyID != generated.Data.KeyID) {
			return kindPKIIssuerData{}, errors.New("unexpected imported CA issuer binding")
		}
		if keyID == generated.Data.KeyID {
			if issuerID != "" {
				return kindPKIIssuerData{}, errors.New("ambiguous imported intermediate CA issuer")
			}
			issuerID = id
		}
	}
	if issuerID == "" {
		return kindPKIIssuerData{}, errors.New("imported intermediate CA lacks its internal key")
	}
	if err := b.writeKindPKI(ctx, token, mount+"/config/issuers", map[string]any{
		"default": issuerID, "default_follows_latest_issuer": false,
	}, nil); err != nil {
		return kindPKIIssuerData{}, err
	}
	var stored kindPKIResponse[kindPKIIssuerData]
	if err := b.call(ctx, http.MethodGet, mount+"/issuer/default", token, nil, &stored); err != nil {
		return kindPKIIssuerData{}, err
	}
	defer clear(stored.Data.PrivateKey)
	if len(stored.Data.PrivateKey) != 0 || stored.Data.IssuerID != issuerID || stored.Data.KeyID != generated.Data.KeyID ||
		!sameKindPKICert(stored.Data.Certificate, cert) || !kindPKIChain(stored.Data.Chain, cert, root) {
		return kindPKIIssuerData{}, errors.New("unexpected persisted intermediate CA")
	}
	keys[keyHash] = true
	return kindPKIIssuerData{Certificate: certPEM, IssuerID: issuerID, KeyID: generated.Data.KeyID}, nil
}

func isDatabaseIssuer(authority string) bool {
	return authority == "kaname-postgres" || authority == "iori-postgres"
}

func kyvernoLeafOnly(role kindPKIRole) bool {
	return role.namespace == "prt-kyverno" && role.name == role.authority &&
		(role.name == "kyverno-admission" || role.name == "kyverno-cleanup")
}

// Kyverno v1.20.0 requires exactly one PEM block in the serving tls.crt.
// cert-manager omits a self-signed end of the chain. Use a second certificate
// for the SAME non-exportable issuing key, name and SKI. The trust distributed
// to the webhooks remains the original platform-signed intermediate.
func (b baoClient) kyvernoLeafIssuer(ctx context.Context, token, mount string, issuer kindPKIIssuerData, root *x509.Certificate) (string, error) {
	authority := strings.TrimPrefix(mount, "pki-")
	intermediate, err := kindIntermediate(root, issuer.Certificate, authority, time.Now())
	if err != nil || (authority != "kyverno-admission" && authority != "kyverno-cleanup") {
		return "", errors.New("invalid OpenBao Kyverno issuer")
	}
	anchor, id, err := b.sameKeyIssuer(ctx, token, mount, issuer, intermediate)
	if err != nil {
		return "", err
	}
	// Automatic discovery can include both representations of the same key.
	// Limit only this issuer's presentation. Keep the default issuer intact.
	if err := b.writeKindPKI(ctx, token, mount+"/issuer/"+id, map[string]any{
		"manual_chain": []string{id}, "usage": []string{"issuing-certificates"},
	}, nil); err != nil {
		return "", err
	}
	var stored kindPKIResponse[kindPKIIssuerData]
	if err := b.call(ctx, http.MethodGet, mount+"/issuer/"+id, token, nil, &stored); err != nil {
		return "", err
	}
	defer clear(stored.Data.PrivateKey)
	if !issuingOnly(stored.Data.Usage) {
		return "", errors.New("unexpected OpenBao Kyverno issuer usage")
	}
	if len(stored.Data.PrivateKey) != 0 || stored.Data.IssuerID != id || stored.Data.KeyID != issuer.KeyID ||
		!sameKindPKICert(stored.Data.Certificate, anchor) || len(stored.Data.Chain) != 1 || !sameKindPKICert(stored.Data.Chain[0], anchor) {
		return "", fmt.Errorf("unexpected OpenBao Kyverno issuer or chain length (%d certificates)", len(stored.Data.Chain))
	}
	return id, nil
}

func issuingOnly(usage string) bool {
	// OpenBao also reports read-only, which carries no additional permission.
	switch usage {
	case "issuing-certificates", "issuing-certificates,read-only", "read-only,issuing-certificates":
		return true
	default:
		return false
	}
}

// PostgreSQL uses OpenSSL without partial-chain verification. Publish the
// self-signed representation of this database's issuing key for its trust
// store. Never give PostgreSQL the platform root: both DBs use the same
// streaming_replica CN. All leaf roles still reference the signed issuer.
func (b baoClient) databaseAnchor(ctx context.Context, token, mount string, issuer kindPKIIssuerData, root *x509.Certificate) (string, error) {
	authority := strings.TrimPrefix(mount, "pki-")
	intermediate, err := kindIntermediate(root, issuer.Certificate, authority, time.Now())
	if err != nil || !isDatabaseIssuer(authority) {
		return "", errors.New("invalid OpenBao database issuer")
	}
	anchor, id, err := b.sameKeyIssuer(ctx, token, mount, issuer, intermediate)
	if err != nil {
		return "", err
	}
	// The temporary issuer is never used to sign leaves. Remove only its
	// certificate record and verify the shared key and original chain again.
	if err := b.call(ctx, http.MethodDelete, mount+"/issuer/"+id, token, nil, nil); err != nil {
		return "", err
	}
	var stored kindPKIResponse[kindPKIIssuerData]
	if err := b.call(ctx, http.MethodGet, mount+"/issuer/default", token, nil, &stored); err != nil {
		return "", err
	}
	defer clear(stored.Data.PrivateKey)
	if len(stored.Data.PrivateKey) != 0 || stored.Data.IssuerID != issuer.IssuerID || stored.Data.KeyID != issuer.KeyID ||
		!sameKindPKICert(stored.Data.Certificate, intermediate) || !kindPKIChain(stored.Data.Chain, intermediate, root) {
		return "", errors.New("unexpected OpenBao database issuing chain")
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: anchor.Raw})), nil
}

func (b baoClient) sameKeyIssuer(ctx context.Context, token, mount string, issuer kindPKIIssuerData, intermediate *x509.Certificate) (*x509.Certificate, string, error) {
	var generated kindPKIResponse[kindPKIIssuerData]
	if err := b.writeKindPKI(ctx, token, mount+"/root/generate/existing", map[string]any{
		"common_name": intermediate.Subject.CommonName, "key_ref": issuer.KeyID, "format": "pem",
		"ttl": kindSameKeyAnchorTTL.String(), "max_path_length": 0, "exclude_cn_from_sans": true,
	}, &generated); err != nil {
		return nil, "", err
	}
	candidate := generated.Data
	defer clear(candidate.PrivateKey)
	anchor, err := sameKeyAnchor(intermediate, candidate.Certificate, time.Now())
	if err != nil || len(candidate.PrivateKey) != 0 || candidate.KeyID != issuer.KeyID ||
		!entityID.MatchString(candidate.IssuerID) || candidate.IssuerID == issuer.IssuerID ||
		!sameKindPKICert(candidate.IssuingCA, anchor) || time.Until(anchor.NotAfter) < kindSameKeyAnchorTTL-2*time.Minute {
		return nil, "", errors.New("invalid OpenBao issuer certificate for the existing key")
	}
	return anchor, candidate.IssuerID, nil
}

func (b baoClient) configureKindPKILeaf(ctx context.Context, token, mount string, role kindPKIRole, issuerID string) error {
	keyType, keyBits := "ec", 256
	if role.ed25519 {
		keyType, keyBits = "ed25519", 0
	} else if role.operatorRSA {
		keyType, keyBits = "rsa", 2048
	}
	domains := append([]string{}, role.dns...)
	uris := []string{}
	if role.uri != "" {
		uris = append(uris, role.uri)
	}
	if role.commonName != "" {
		domains = append(domains, role.commonName)
	}
	server := len(role.dns) != 0
	client := role.dualTLS || !server && (role.uri != "" || role.databaseUser || kindCommonNameClient(role))
	if err := b.writeKindPKI(ctx, token, mount+"/roles/"+role.name, map[string]any{
		"issuer_ref": issuerID, "ttl": kindPKILeafTTL, "max_ttl": kindPKILeafTTL,
		"key_type": keyType, "key_bits": keyBits, "key_usage": []string{"DigitalSignature"},
		"require_cn": role.commonName != "", "use_csr_common_name": false, "use_csr_sans": false,
		"allow_any_name": false, "allow_localhost": false, "allow_token_displayname": false,
		"allow_bare_domains": len(domains) != 0, "allowed_domains": domains, "allowed_domains_template": false,
		"allow_subdomains": false, "allow_glob_domains": (role.name == cnpgTenantServerRole || role.databaseClientSuffix != ""), "allow_wildcard_certificates": false, "enforce_hostnames": !role.databaseUser,
		"allow_ip_sans": role.ip != "", "allowed_uri_sans": uris, "allowed_uri_sans_template": false, "allowed_other_sans": []string{},
		"server_flag": server && !role.codeSigning, "client_flag": client && !role.codeSigning,
		"code_signing_flag": role.codeSigning, "email_protection_flag": false,
		"basic_constraints_valid_for_non_ca": true, "generate_lease": false, "not_before_bound": "forbid", "not_after_bound": "forbid",
	}, nil); err != nil {
		return err
	}

	name := "bao-" + role.name
	policy, err := kindPKIIssuerPolicy(mount+"/sign/"+role.name, role)
	if err != nil {
		return err
	}
	if err := b.ensureKindIssuerPolicy(ctx, token, name, policy); err != nil {
		return err
	}
	return b.writeKindPKI(ctx, token, "auth/k8s-kind/role/"+name, map[string]any{
		"bound_service_account_names": []string{name}, "bound_service_account_namespaces": []string{role.namespace},
		"audience": "vault://" + role.namespace + "/" + name, "token_policies": []string{name},
		"token_type": "batch", "token_ttl": "1m", "token_max_ttl": "1m", "token_no_default_policy": true,
	}, nil)
}

var errIssuerPolicyExists = errors.New("OpenBao issuer policy already exists")

func issuerPolicyExists(body io.Reader) bool {
	const limit = 2048
	payload, err := io.ReadAll(io.LimitReader(body, limit+1))
	defer clear(payload)
	if err != nil || len(payload) > limit {
		return false
	}
	data, err := nativecreate.DecodeObject(payload)
	return err == nil && len(data) == 1 && baoAuditSingleton(data["errors"], "check-and-set parameter set to -1 on existing entry")
}

// A cert-manager role may be bound only after we have verified its exact
// create-only policy. A lost answer permits another CAS create only after
// a successful read shows the policy is absent.
func (b baoClient) ensureKindIssuerPolicy(ctx context.Context, token, name, policy string) error {
	path := "sys/policies/acl/" + name
	current, err := b.readDatabaseEnrollmentRecord(ctx, token, path)
	if err != nil {
		return err
	}
	for attempt := 0; current == nil && attempt < 2; attempt++ {
		writeErr := b.writeKindPKI(ctx, token, path, map[string]any{
			"policy": policy, "cas": "-1", "cas_required": true,
		}, nil)
		// A late commit of the first request can race the second CAS.
		// Only this exact rejection allows us to verify it by reading.
		lateCommit := attempt == 1 && errors.Is(writeErr, errIssuerPolicyExists)
		if writeErr != nil && !errors.Is(writeErr, errBaoReplyLost) && !lateCommit {
			return writeErr
		}
		current, err = b.readDatabaseEnrollmentRecord(ctx, token, path)
		if err != nil {
			return errors.Join(writeErr, err)
		}
		if writeErr == nil {
			break
		}
	}
	if databaseDataPolicyVersion(current, name, policy) != 1 {
		return fmt.Errorf("OpenBao issuer policy %s does not match its initial version", name)
	}
	return ctx.Err()
}

func kindCommonNameClient(role kindPKIRole) bool {
	return role.authority == "projection-client" || role.authority == kindD5BindingClientCA
}

// cert-manager sends CSR names separately. Validate those fields in the ACL
// because a legacy PKI role matches email SAN domains against allowed_domains.
func kindPKIIssuerPolicy(path string, role kindPKIRole) (string, error) {
	type rule struct {
		Capabilities []string            `json:"capabilities"`
		Required     []string            `json:"required_parameters,omitempty"`
		Allowed      map[string][]string `json:"allowed_parameters,omitempty"`
	}
	allowed := map[string][]string{
		"csr": {}, "ttl": {}, "common_name": {""}, "ip_sans": {""},
		"alt_names": {""}, "uri_sans": {""}, "exclude_cn_from_sans": {"true"},
	}
	required := []string{"csr"}
	if len(role.dns) > 0 {
		required = append(required, "alt_names")
		allowed["alt_names"] = []string{strings.Join(role.dns, ",")}
		if role.name == cnpgTenantServerRole {
			// ACL parameters support suffix matching. The PKI role also
			// checks the prefix and Kubernetes enforces the 24 hex digits.
			allowed["alt_names"] = []string{"*" + cnpgTenantServerSuffix}
		}
	}
	if role.uri != "" {
		required = append(required, "uri_sans")
		allowed["uri_sans"] = []string{role.uri}
	}
	if role.ip != "" {
		required = append(required, "ip_sans")
		allowed["ip_sans"] = []string{role.ip}
	}
	if role.commonName != "" {
		required = append(required, "common_name", "exclude_cn_from_sans")
		allowed["common_name"] = []string{role.commonName}
		if role.databaseClientSuffix != "" {
			// Kubernetes checks the exact order name. The PKI role also
			// requires the iori- prefix and a distinct client suffix.
			allowed["common_name"] = []string{"*" + role.databaseClientSuffix}
		}
	}
	if len(required) == 1 {
		return "", errors.New("OpenBao certificate identity must not be empty")
	}
	policy := struct {
		Paths map[string]rule `json:"path"`
	}{
		Paths: map[string]rule{
			path:         {Capabilities: []string{"update"}, Required: required, Allowed: allowed},
			"sys/health": {Capabilities: []string{"read"}},
		},
	}
	data, err := json.Marshal(policy)
	if err != nil {
		return "", errors.New("cannot encode OpenBao Kind PKI policy")
	}
	return string(data), nil
}

func (b baoClient) writeKindPKI(ctx context.Context, token, path string, fields map[string]any, out any) error {
	body, err := json.Marshal(fields)
	if err != nil {
		return errors.New("cannot encode OpenBao Kind PKI request")
	}
	return b.call(ctx, http.MethodPost, path, token, body, out)
}

func decodeKindPKIPEM(data, kind string) []byte {
	data = strings.TrimSpace(data)
	if !strings.HasPrefix(data, "-----BEGIN "+kind+"-----") {
		return nil
	}
	block, rest := pem.Decode([]byte(data))
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil
	}
	return block.Bytes
}

func parseKindPKICA(data, name string, ttl time.Duration, pathLen int) (*x509.Certificate, error) {
	now := time.Now()
	cert, err := trustedKindCA(data, name, ttl, pathLen, now)
	if err != nil {
		return nil, err
	}
	const skew = 2 * time.Minute
	if cert.NotBefore.Before(now.Add(-skew)) || cert.NotAfter.Sub(now) < ttl-skew {
		return nil, errors.New("unexpected CA certificate lifetime at creation")
	}
	return cert, nil
}

func trustedKindCA(data, name string, ttl time.Duration, pathLen int, now time.Time) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(decodeKindPKIPEM(data, "CERTIFICATE"))
	if err != nil {
		return nil, errors.New("invalid CA certificate encoding")
	}
	const skew = 2 * time.Minute
	if !kindPKISubject(cert.RawSubject, name) || !kindPKIP256(cert.PublicKey) || cert.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		!cert.IsCA || !cert.BasicConstraintsValid || cert.MaxPathLen != pathLen || cert.MaxPathLenZero != (pathLen == 0) ||
		cert.KeyUsage&x509.KeyUsageCertSign == 0 || cert.KeyUsage&x509.KeyUsageCRLSign == 0 ||
		len(cert.ExtKeyUsage) != 0 || len(cert.UnknownExtKeyUsage) != 0 || len(cert.UnhandledCriticalExtensions) != 0 ||
		len(cert.SubjectKeyId) == 0 || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) ||
		cert.NotAfter.Sub(cert.NotBefore) > ttl+skew {
		return nil, errors.New("unexpected CA certificate constraints")
	}
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			return nil, errors.New("unexpected CA subject alternative name")
		}
	}
	return cert, nil
}

func kindPKISubject(subject []byte, commonName string) bool {
	expected, err := asn1.Marshal(pkix.Name{CommonName: commonName}.ToRDNSequence())
	return err == nil && bytes.Equal(subject, expected)
}

func kindPKIP256(key any) bool {
	public, ok := key.(*ecdsa.PublicKey)
	return ok && public.Curve == elliptic.P256()
}

func sameKindPKICert(data string, cert *x509.Certificate) bool {
	return bytes.Equal(decodeKindPKIPEM(data, "CERTIFICATE"), cert.Raw)
}

func kindPKIChain(chain []string, intermediate, root *x509.Certificate) bool {
	return len(chain) == 2 && sameKindPKICert(chain[0], intermediate) && sameKindPKICert(chain[1], root)
}
