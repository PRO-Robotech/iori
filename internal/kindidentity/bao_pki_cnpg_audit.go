// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

// No leaf is created at install time. Each accepted order gets exactly its
// own writer Service name through a namespaced cert-manager Issuer.
const cnpgTenantServerRole = "iori-cnpg-tenant-server"
const cnpgTenantServerSuffix = "-pg-rw.prt-cnpg.svc"

const cnpgAuditReaderClientName = "iori-controller-cnpg-audit-reader-client"
const cnpgCaptureClientsMap = "iori-cnpg-qualification-clients"
const kindCNPGQualificationCaptureDNS = "iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local"

var kindCNPGNativeAuditPKIRoles = [...]kindPKIRole{
	{name: "iori-cnpg-audit-reader-server", namespace: "prt-cnpg", authority: "backend-servers",
		dns: []string{kindCNPGQualificationCaptureDNS}, uri: "spiffe://iori-kind.local/owners/iori-cnpg-qualification-capture"},
	{name: "iori-cnpg-audit-lifecycle-server", namespace: "prt-cnpg", authority: "backend-servers",
		dns: []string{kindCNPGQualificationCaptureDNS}, uri: "spiffe://iori-kind.local/owners/iori-cnpg-audit-lifecycle"},
	{name: "iori-cnpg-audit-events-server", namespace: "prt-cnpg", authority: "backend-servers",
		dns: []string{kindCNPGQualificationCaptureDNS}, uri: "spiffe://iori-kind.local/owners/iori-cnpg-audit-events"},
	{name: "iori-cnpg-audit-lifecycle-client", namespace: "prt-cnpg", authority: "proxy-client",
		uri: "spiffe://iori-kind.local/control-plane/cnpg-audit-lifecycle"},
	{name: "iori-cnpg-audit-events-client", namespace: "prt-cnpg", authority: "proxy-client",
		uri: "spiffe://iori-kind.local/ns/kube-system/sa/kube-apiserver-audit-events"},
	{name: "iori-cnpg-qualification-target-client", namespace: "prt-cnpg", authority: "candidate-client",
		uri: "spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-capture"},
	{name: "iori-cnpg-qualification-wal-client", namespace: "prt-cnpg", authority: "proxy-client",
		uri: "spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-wal"},
	{name: "iori-cnpg-qualification-postgres-client", namespace: "prt-cnpg", authority: "iori-postgres",
		commonName: "iori_database_qualification_capture", databaseUser: true},
	{name: "iori-cnpg-qualification-directory-client", namespace: "prt-cnpg", authority: "iori-postgres",
		commonName: "iori_database_qualification_capture_directory", databaseUser: true},
	{name: "iori-cnpg-audit-cut-signing", namespace: "prt-cnpg", authority: "iori-signing", commonName: "iori-cnpg-audit-cut-signing", ed25519: true},
	{name: "iori-cnpg-guard-lease-signing", namespace: "prt-cnpg", authority: "iori-signing", commonName: "iori-cnpg-guard-lease-signing", ed25519: true},
	{name: "iori-cnpg-qualification-capture-signing", namespace: "prt-cnpg", authority: "iori-signing",
		commonName: "iori-cnpg-qualification-capture-signing", ed25519: true},
}
