// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"time"
)

const (
	databaseOperatorFenceRole   = "iori-cnpg-operator-fence-signing"
	databaseOperatorFencePublic = "cnpg-operator-fence.ed25519"
	databaseV2EndpointMap       = "openbao-database-v2-endpoints"
	databaseAuditClientMap      = "openbao-native-audit-client"
	databaseAuditClientName     = "iori-controller-openbao-audit-client"
	databaseAuditClientSPKI     = databaseAuditClientName + ".spki.sha256"
)

// The migration issuer authenticates to CNPG by common name. This key may
// rotate independently of the immutable endpoint pins used by the V2 broker.
var migrationIssuerPostgres = kindPKIRole{
	name: "openbao-platform-to-iori-postgres-client", namespace: openBaoNamespace, authority: "iori-postgres",
	commonName: "openbao_platform_controller", databaseUser: true,
}

const migrationApprovalSigner = "iori-api-migration-approval"

var migrationApprovalSigningRole = kindPKIRole{
	name: migrationApprovalSigner, namespace: "prt-iori", authority: "iori-signing",
	commonName: migrationApprovalSigner, ed25519: true,
}

func (profile kindPKIProfile) installationRoles(nativeJobs bool) []kindPKIRole {
	roles := profile.roles()
	if profile == databaseKindPKIProfile && nativeJobs {
		roles = append(roles, migrationIssuerPostgres, migrationApprovalSigningRole)
		roles = append(roles, cnpgMigrationClientIssuers[:]...)
	}
	return roles
}

var databaseV2EndpointRoles = [...]kindPKIRole{
	{name: "openbao-platform-database-server", namespace: "prt-openbao", authority: "backend-servers",
		dns: []string{"openbao-platform-controller.prt-openbao.svc.cluster.local"}, uri: "spiffe://iori-kind.local/owners/openbao-platform-database"},
	{name: "openbao-platform-database-client", namespace: "prt-openbao", authority: "proxy-client",
		uri: "spiffe://iori-kind.local/ns/prt-openbao/sa/openbao-platform-database"},
	{name: "openbao-native-audit-server", namespace: "prt-openbao", authority: "backend-servers",
		dns: []string{"openbao-native-audit.prt-openbao.svc.cluster.local"}, uri: "spiffe://iori-kind.local/owners/openbao-native-audit"},
	{name: databaseOperatorFenceRole, namespace: "prt-openbao", authority: "iori-signing",
		commonName: databaseOperatorFenceRole, ed25519: true},
}

func databaseV2EndpointPins(now time.Time, read func(string) ([]byte, error)) (map[string]string, error) {
	nativeJobs, err := ConfiguredNativeJobs()
	if err != nil {
		return nil, err
	}
	roles := databaseV2EndpointRoles[:]
	if nativeJobs {
		roles = append(roles, migrationIssuerPostgres)
	}
	leaves, err := verifyBaoCertificates(roles, now, read)
	if err != nil {
		return nil, err
	}
	pins := make(map[string]string, len(databaseV2EndpointRoles))
	seen := make(map[[sha256.Size]byte]bool)
	for _, role := range roles {
		leaf := leaves[role.name]
		pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if seen[pin] {
			return nil, errors.New("OpenBao database endpoints share a TLS key")
		}
		seen[pin] = true
		if role.name == migrationIssuerPostgres.name {
			continue
		}
		if role.name == databaseOperatorFenceRole {
			public, ok := leaf.PublicKey.(ed25519.PublicKey)
			if !ok || len(public) != ed25519.PublicKeySize || ([ed25519.PublicKeySize]byte)(public) == ([ed25519.PublicKeySize]byte{}) {
				return nil, errors.New("invalid independent CNPG operator fence signing key")
			}
			pins[databaseOperatorFencePublic] = base64.RawURLEncoding.EncodeToString(public)
			continue
		}
		pins[role.name+".spki.sha256"] = digest(leaf.RawSubjectPublicKeyInfo)
	}
	openBaoPEM, err := read("openbao-server.crt")
	if err != nil {
		return nil, err
	}
	cert, _ := pem.Decode(openBaoPEM)
	if cert == nil || cert.Type != "CERTIFICATE" {
		return nil, errors.New("missing OpenBao listener certificate")
	}
	openBao, err := x509.ParseCertificate(cert.Bytes)
	if err != nil || seen[sha256.Sum256(openBao.RawSubjectPublicKeyInfo)] {
		return nil, errors.New("invalid independent OpenBao listener key")
	}
	pins["openbao-server.spki.sha256"] = digest(openBao.RawSubjectPublicKeyInfo)
	return pins, nil
}
