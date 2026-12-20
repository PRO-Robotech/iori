// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"os"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// A chart-only name change must fail before bootstrap. A Vault role with
// different names would reject the request after the server was initialized.
func TestBaoChartMatchesSigningRoles(t *testing.T) {
	f, err := os.Open("../../deploy/kind-mvp/prerequisites/helm/bao-certificates/files/inventory.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type certificate struct {
		CertificateName string   `yaml:"certificateName"`
		Authority       string   `yaml:"authority"`
		DNS             []string `yaml:"dnsNames"`
		URIs            []string `yaml:"uris"`
		IPs             []string `yaml:"ipAddresses"`
		Name            string   `yaml:"commonName"`
		Usage           string   `yaml:"usage"`
		Dual            bool     `yaml:"controlPlane"`
		Algorithm       string   `yaml:"algorithm"`
		Secret          string   `yaml:"secretName"`
		Persistent      bool     `yaml:"persistent"`
	}
	var inventory map[string]struct {
		Certificates map[string]certificate `yaml:"certificates"`
		PeerTrust    []string               `yaml:"peerTrust"`
	}
	decoder := yaml.NewDecoder(f)
	decoder.KnownFields(true)
	if err := decoder.Decode(&inventory); err != nil {
		t.Fatal(err)
	}
	// The active OpenBao chart takes ownership of these two existing
	// profiles. The archived standalone inventory remains its input.
	for _, name := range []string{"iori-oauth-mint", "kaname-internal"} {
		cert, ok := inventory["prt-iori"].Certificates[name]
		if !ok {
			t.Fatalf("missing profile for the platform portal certificate %s", name)
		}
		inventory["prt-openbao"].Certificates[name] = cert
		delete(inventory["prt-iori"].Certificates, name)
	}
	auditFile, err := os.Open("../../deploy/platform/cnpg/files/audit-certificates.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer auditFile.Close()
	var auditRoles map[string]certificate
	decoder = yaml.NewDecoder(auditFile)
	decoder.KnownFields(true)
	if err := decoder.Decode(&auditRoles); err != nil {
		t.Fatal(err)
	}
	for name, role := range auditRoles {
		certificateName := "tls-" + name
		if base, signing := strings.CutSuffix(name, "-signing"); signing {
			certificateName = "tls-" + base + "-signer"
			if role.Secret != certificateName {
				t.Fatalf("CNPG signer %s requires its namesake Secret", name)
			}
		}
		if _, already := inventory["prt-cnpg"].Certificates[name]; already || role.CertificateName != certificateName {
			t.Fatalf("unexpected CNPG audit certificate %s", name)
		}
		inventory["prt-cnpg"].Certificates[name] = role
	}
	names := map[string]bool{}
	for _, role := range slices.Concat(kindPKIRoles[:], kindCNPGNativeAuditPKIRoles[:], []kindPKIRole{databaseOperatorFenceSigningRole}) {
		c, ok := inventory[role.namespace].Certificates[role.name]
		if !ok || names[role.name] {
			t.Fatalf("missing or duplicate signer %s/%s", role.namespace, role.name)
		}
		names[role.name] = true
		delete(inventory[role.namespace].Certificates, role.name)
		usage := "client auth"
		if role.codeSigning {
			usage = "code signing"
		} else if len(role.dns) > 0 {
			usage = "server auth"
		} else if role.commonName != "" && !role.databaseUser && !kindCommonNameClient(role) {
			usage = ""
		}
		if c.Authority != role.authority || !slices.Equal(c.DNS, role.dns) ||
			len(c.URIs) > 1 || strings.Join(c.URIs, "") != role.uri ||
			len(c.IPs) > 1 || strings.Join(c.IPs, "") != role.ip ||
			c.Name != role.commonName || c.Dual != role.dualTLS || c.Usage != usage {
			t.Errorf("certificate request does not match OpenBao policy for %s", role.name)
		}
		algorithm := ""
		if role.ed25519 {
			algorithm = "Ed25519"
		} else if role.operatorRSA {
			algorithm = "RSA"
		}
		if c.Algorithm != algorithm {
			t.Errorf("unexpected private key algorithm for %s", role.name)
		}
		_, epochPin := auditRoles[role.name]
		if c.Persistent != (epochPin || strings.HasPrefix(role.name, "d5-") || role.d5Pin || role.codeSigning || (role.ed25519 && !role.proofCertificate) || role.authority == "proxy-client" || role.authority == "projection-client" || role.name == "kaname-server" || role.name == "kaname-bootstrap-signer" || role.name == "openbao-server") {
			t.Errorf("unexpected key rotation policy for %s", role.name)
		}
		expectedSecret := map[string]string{
			"kaname-environment-withdrawal-receipt":   "tls-kaname-environment-withdrawal-receipt-signer",
			"iori-cnpg-audit-cut-signing":             "tls-iori-cnpg-audit-cut-signer",
			"iori-cnpg-qualification-capture-signing": "tls-iori-cnpg-qualification-capture-signer",
			"iori-cnpg-guard-lease-signing":           "tls-iori-cnpg-guard-lease-signer",
			"managed-https-issuer-client":             "tls-iori-managed-https-issuer-client",
			"cnpg-webhook":                            "cnpg-webhook-cert",
			"victoria-webhook":                        "iori-victoria-operator-validation",
			"kyverno-admission":                       "iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-pair",
			"kyverno-cleanup":                         "kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-pair",
		}[role.name]
		if role.dualTLS {
			expectedSecret = role.name
		}
		if c.Secret != expectedSecret {
			t.Errorf("unexpected Secret target for %s", role.name)
		}
	}
	authorities := fullKindPKIProfile.authorities()
	for ns, profile := range inventory {
		if slices.Contains(profile.PeerTrust, kindD5BindingClientCA) != (ns == "prt-iori") {
			t.Errorf("unexpected D5 binding peer trust in %s", ns)
		}
		if slices.Contains(profile.PeerTrust, "native-admission-client") {
			t.Errorf("unexpected native admission client peer trust in %s", ns)
		}
		for name := range profile.Certificates {
			t.Errorf("certificate without pinned role: %s/%s", ns, name)
		}
		for _, peer := range profile.PeerTrust {
			if !slices.Contains(authorities, peer) {
				t.Errorf("unknown peer CA %s/%s", ns, peer)
			}
		}
	}
}

func TestBaoChartMatchesIoriBaseVerificationRoles(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/kind-mvp/prerequisites/helm/bao-certificates/files/iori-base.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	if err := yaml.Unmarshal(raw, &names); err != nil {
		t.Fatal(err)
	}
	names = slices.DeleteFunc(names, func(name string) bool { return name == "iori-oauth-mint" || name == "kaname-internal" })
	if len(names) != 34 || !slices.Equal(names, ioriBaseCertificateRoles[:]) {
		t.Fatal("the active Iori chart and Go must verify the same 34 sorted certificate roles")
	}
	checksum := digest([]byte(strings.Join(names, "\n")))
	if _, err := baoCertificateVerificationRoles("prt-iori", ioriBaseCertificateProfile, checksum); err != nil {
		t.Fatal(err)
	}
}
