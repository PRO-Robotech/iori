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
		Authority  string   `yaml:"authority"`
		DNS        []string `yaml:"dnsNames"`
		URIs       []string `yaml:"uris"`
		IPs        []string `yaml:"ipAddresses"`
		Name       string   `yaml:"commonName"`
		Usage      string   `yaml:"usage"`
		Dual       bool     `yaml:"controlPlane"`
		Algorithm  string   `yaml:"algorithm"`
		Secret     string   `yaml:"secretName"`
		Persistent bool     `yaml:"persistent"`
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
	names := map[string]bool{}
	for _, role := range kindPKIRoles {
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
		} else if role.commonName != "" && !role.databaseUser && role.authority != "projection-client" {
			usage = ""
		}
		if c.Authority != role.authority || !slices.Equal(c.DNS, role.dns) ||
			len(c.URIs) > 1 || strings.Join(c.URIs, "") != role.uri ||
			len(c.IPs) > 1 || strings.Join(c.IPs, "") != role.ip ||
			c.Name != role.commonName || c.Dual != role.dualTLS || c.Usage != usage {
			t.Errorf("certificate request does not match OpenBao policy for %s", role.name)
		}
		if (role.ed25519 && c.Algorithm != "Ed25519") || (!role.ed25519 && c.Algorithm != "") {
			t.Errorf("unexpected private key algorithm for %s", role.name)
		}
		if c.Persistent != (role.codeSigning || role.ed25519 || role.authority == "wal-client" || role.authority == "projection-client" || role.name == "kaname-server" || role.name == "kaname-bootstrap-signer") {
			t.Errorf("unexpected key rotation policy for %s", role.name)
		}
		if c.Secret != "" && (!role.dualTLS || c.Secret != role.name) {
			t.Errorf("unexpected Secret target for %s", role.name)
		}
	}
	authorities := kindPKIAuthorities()
	for ns, profile := range inventory {
		if slices.Contains(profile.PeerTrust, "native-admission-client") != (ns == "prt-iori") {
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
