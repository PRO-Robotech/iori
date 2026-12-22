//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestProtectedVaultProjectionAcceptsNextCAFromStaleOverlapBundle(t *testing.T) {
	dir, oldDir := protectedFixtureDir(t), protectedFixtureDir(t)
	oldCA, _ := writeTLSFiles(t, oldDir)
	nextCA, nextKey := writeTLSFiles(t, dir)
	oldPEM, nextPEM := readAuthorityFixture(t, oldCA), readAuthorityFixture(t, nextCA)
	oldBlock, _ := pem.Decode(oldPEM)
	nextBlock, _ := pem.Decode(nextPEM)
	now := time.Now().UTC()
	t.Setenv("IORI_SYSTEM_CA_ROTATION", fmt.Sprintf(`{"from":%q,"next":"%x","previous":"%x","until":%q}`,
		now.Add(-2*time.Minute).Format(time.RFC3339), sha256.Sum256(nextBlock.Bytes),
		sha256.Sum256(oldBlock.Bytes), now.Add(-time.Minute).Format(time.RFC3339)))
	staleBundle := writeFile(t, dir, "overlap-ca.pem", append(oldPEM, nextPEM...), 0644)
	server := effectTestCertificate(t, dir, nextCA, nextKey, "projection", "spiffe://fixture.test/iori/projection", x509.ExtKeyUsageServerAuth, 41)
	edge := testServiceIdentity(t, dir, nextCA, nextKey, "api-edge", kindKanameAPIEdgeURI, x509.ExtKeyUsageClientAuth, 42, nil)
	edge.CAFile = staleBundle
	profile := VaultProjectionAuthorityConfig{
		Listen:     ControllerListener{Address: ":11443", CertificateFile: server.CertificateFile, KeyFile: server.KeyFile, ClientCAFile: nextCA},
		CallerURIs: []string{"spiffe://fixture.test/projector/reconciler"},
		Projects:   []vaultgrant.RoleProject{},
		Timeout:    Duration(time.Second),
		Kaname:     KanameScopedPeer{Address: kindKanameInternal + ":9091", PeerURI: kindKanameServerURI, TLS: edge},
	}
	admission, err := (KanameAdmission{
		TLS: edge, IAMAddress: profile.Kaname.Address,
		IntrospectionURL: "https://" + kindKanameInternal + ":9097/internal/tokens/introspect",
	}).loadRuntime("https://kaname.prt-kaname.svc.cluster.local:9096", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	installed := apiruntime.Config{PublicKaname: admission, PrivateKaname: admission}
	installed.Vault.Protected = &apiruntime.ProtectedVaultConfig{Admission: admission}
	installed.Vault.Transport.AuthMode = vaultkv.AuthProtectedOAuth
	cfg := Config{VaultProjectionAuthority: &profile, Runtime: RuntimeConfig{
		Victoria: &victoriaConfig{MetricsProxy: &metricsProxyEndpoint{}},
	}}
	_, peer, err := cfg.loadVaultProjectionAuthority(installed)
	if err != nil {
		t.Fatal(err)
	}
	nextOnly := x509.NewCertPool()
	nextOnly.AppendCertsFromPEM(nextPEM)
	if !peer.TLS.RootCAs.Equal(nextOnly) {
		t.Fatal("projection effect reader kept the retired CA after the cutoff")
	}
}

func TestProtectedKanameAuthorityPeersRecheckLiveRoleMaterial(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	registration := testServiceIdentity(t, dir, ca, key, "registration", kindKanameRegistrationURI, x509.ExtKeyUsageClientAuth, 41, nil)
	edge := testServiceIdentity(t, dir, ca, key, "edge", kindKanameAPIEdgeURI, x509.ExtKeyUsageClientAuth, 42, nil)
	registrationConfig := KanameScopedPeer{Address: kindKanameInternal + ":9091", PeerURI: kindKanameServerURI, TLS: registration}
	effectConfig := KanameScopedPeer{Address: kindKanameInternal + ":9091", PeerURI: kindKanameServerURI, TLS: edge}
	descriptor := installedAPITestDescriptor(t, "ExchangeVaultGrant")
	cfg := Config{
		Runtime: RuntimeConfig{
			Victoria: &victoriaConfig{MetricsProxy: &metricsProxyEndpoint{}},
			KanameAuthorities: &KanameAuthorities{
				Registration: registrationConfig, SourceRevision: strings.Repeat("1", 40),
				DescriptorFile: writeFile(t, dir, "kaname-api.pb", descriptor, 0400), DescriptorSHA256: fmt.Sprintf("%x", sha256.Sum256(descriptor)),
			},
		},
		VaultProjectionAuthority: &VaultProjectionAuthorityConfig{Kaname: effectConfig},
	}
	effectPeer := kanameauthority.Peer{Address: effectConfig.Address, PeerURI: effectConfig.PeerURI}
	var duplicateAdmission *tls.Config
	admission := access.KanameConfig{
		IAMAddress: effectPeer.Address, IntrospectionURL: "https://" + kindKanameInternal + ":9097/internal/tokens/introspect",
		ReadTLS: func() (access.KanameTLSMaterial, error) {
			if duplicateAdmission != nil {
				return access.KanameTLSMaterial{Primary: duplicateAdmission}, nil
			}
			config, deadline, err := loadSystemKanameTLS(edge, kindKanameAPIEdgeURI, time.Now())
			return access.KanameTLSMaterial{Primary: config, Deadline: deadline}, err
		},
	}
	loadedDescriptor, registrationPeer, err := cfg.loadInstalledRegistration(&effectPeer, []access.KanameConfig{admission})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(descriptor, loadedDescriptor) || registrationPeer.ReadTLS == nil || effectPeer.ReadTLS == nil {
		t.Fatal("protected installation did not wire rotating readers with its pinned descriptor")
	}
	check := func(wantRegistration, wantEffect int64) {
		t.Helper()
		checkSnapshot := func(peer kanameauthority.Peer, want int64) {
			t.Helper()
			current, expiry, err := peer.ReadTLS()
			if want == 0 {
				if current != nil || !expiry.IsZero() || err == nil {
					t.Fatal("unsafe material left an authority transport usable")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			leaf := current.Certificates[0].Leaf
			if leaf.SerialNumber.Int64() != want || expiry.After(leaf.NotAfter) || !expiry.After(time.Now()) {
				t.Fatalf("snapshot serial and expiry = %d, %s, want %d and a live deadline <= %s", leaf.SerialNumber.Int64(), expiry, want, leaf.NotAfter)
			}
		}
		checkSnapshot(registrationPeer, wantRegistration)
		checkSnapshot(effectPeer, wantEffect)
	}
	check(41, 42)

	// The repeated file paths model updated cert-manager material.
	testServiceIdentity(t, dir, ca, key, "registration", kindKanameRegistrationURI, x509.ExtKeyUsageClientAuth, 43, nil)
	testServiceIdentity(t, dir, ca, key, "edge", kindKanameAPIEdgeURI, x509.ExtKeyUsageClientAuth, 44, nil)
	check(43, 44)

	duplicateAdmission, err = registration.Load()
	if err != nil {
		t.Fatal(err)
	}
	check(0, 0)
	duplicateAdmission = nil
	check(43, 44)

	testServiceIdentity(t, dir, ca, key, "registration", kindKanameAPIEdgeURI, x509.ExtKeyUsageClientAuth, 45, nil)
	check(0, 0)
	testServiceIdentity(t, dir, ca, key, "registration", kindKanameRegistrationURI, x509.ExtKeyUsageClientAuth, 46, nil)
	check(46, 44)
}

func readAuthorityFixture(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
