//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/spec"
)

func TestDatabaseConfiguredProviderUsesLiveFederationAndEnrollment(t *testing.T) {
	s := directoryWireSelection()
	a := newDatabaseReferenceTestAuthority(t)
	const writerURI = "spiffe://database.example/writer"
	writer := effectTestCertificate(t, a.dir, a.ca, a.caKey, "provider", writerURI, x509.ExtKeyUsageServerAuth, 10)
	broker := effectTestCertificate(t, a.dir, a.ca, a.caKey, "data-broker", "spiffe://database.example/data", x509.ExtKeyUsageClientAuth, 11)
	metadata := effectTestCertificate(t, a.dir, a.ca, a.caKey, "provider-metadata", "spiffe://database.example/metadata", x509.ExtKeyUsageClientAuth, 12)
	metadataLeaf := scopedOwnerTestLeaf(t, metadata)
	listener := NativeDatabaseProviderRuntime{
		PeerURI: metadataLeaf.URIs[0].String(), PeerSPKI: sha256.Sum256(metadataLeaf.RawSubjectPublicKeyInfo),
		Listen: ControllerListener{Address: "127.0.0.1:1", CertificateFile: writer.CertificateFile, KeyFile: writer.KeyFile, ClientCAFile: a.ca}}
	server, err := databaseProviderProbeListener(listener)
	if err != nil {
		t.Fatal(err)
	}
	var probes, reads atomic.Int32
	var incarnation atomic.Bool
	probe := func(ctx context.Context, scope dborderowner.Scope, class string) (time.Time, error) {
		probes.Add(1)
		if scope != s.Scope || class != spec.DatabaseClassPostgresSmall {
			t.Errorf("foreign offer probe %v", scope)
		}
		return time.Now().Add(time.Second), ctx.Err()
	}
	handler, err := databaseProviderDirectoryHandler(s.Scope.InstallationID, listener, probe, func(ctx context.Context, asked DatabaseProviderSelection) (databaseProviderProfile, error) {
		reads.Add(1)
		if asked != s {
			return databaseProviderProfile{}, dborderowner.ErrNotFound
		}
		p := directoryWireProfile(time.Now().Add(time.Minute))
		if incarnation.Load() {
			p.Enrollment.NamespaceID = "rotated"
		}
		return p, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	remote := httptest.NewUnstartedServer(handler)
	remote.TLS = server.TLSConfig
	remote.Config.ErrorLog = server.ErrorLog
	remote.StartTLS()
	t.Cleanup(remote.Close)
	c := databaseWorkloadConfiguration{
		InstallationID: s.Scope.InstallationID, ComponentID: s.ComponentID,
		Provider:                     ReadOwner{Origin: remote.URL, PeerURI: writerURI, TLS: metadata},
		ProviderCertificateFile:      writer.CertificateFile,
		BindingClientCertificateFile: a.client.CertificateFile, BindingClientKeyFile: a.client.KeyFile,
		Data: databaseDataProfileConfig{VaultPathPrefix: s.Vault.KVMount + "/data/orders",
			Lease: dataLeaseTestClientConfig(t, a, broker, "https://lease.example", a.signing.Public().(ed25519.PublicKey))},
	}
	guard := vaultWorkloadRouteConfiguration{Timeout: Duration(2 * time.Second), Proof: vaultWorkloadRouteProof{ClusterID: s.ClusterID},
		Vault: vaultRouteUpstream{Origin: s.Vault.Origin}, NativeObservation: &nativeVaultWorkloadObservation{
			TargetID: s.TargetID, DatabaseMounts: []string{s.Vault.KVMount}}}
	open, preflight, err := c.openProvider(guard)
	if err != nil {
		t.Fatal(err)
	}
	if until, err := preflight(t.Context(), s.Scope, spec.DatabaseClassPostgresSmall); err != nil || !time.Now().Before(until) ||
		probes.Load() != 1 || reads.Load() != 0 {
		t.Fatalf("offer required an assignment or token: %v", err)
	}
	session, err := open(t.Context(), s)
	if err != nil || session.Selection != s || session.VaultPathPrefix != c.Data.VaultPathPrefix || session.Issue == nil || session.Probe == nil {
		t.Fatalf("live provider session: %+v %v", session, err)
	}
	if err := session.Confirm(t.Context(), s, session.Enrollment); err != nil || reads.Load() != 2 {
		t.Fatalf("fresh confirmation: %v", err)
	}
	other := s
	other.ServiceAccountID = "sva00000000000000002"
	if session.Confirm(t.Context(), other, session.Enrollment) == nil || reads.Load() != 2 {
		t.Fatal("provider confirmed another federated principal")
	}
	if _, err := open(t.Context(), other); !errors.Is(err, dborderowner.ErrNotFound) {
		t.Fatalf("foreign principal was not checked at the writer: %v", err)
	}
	incarnation.Store(true)
	if session.Confirm(t.Context(), s, session.Enrollment) == nil {
		t.Fatal("changed provider namespace was accepted")
	}
	other = s
	other.Vault.Origin = "https://other.example"
	count := reads.Load()
	if _, err := open(t.Context(), other); err == nil || reads.Load() != count {
		t.Fatal("foreign endpoint reached the writer")
	}
	// Even a currently trusted replacement with the same URI must match
	// the pinned writer leaf. Neither call may silently fall back to CA trust.
	otherWriter := effectTestCertificate(t, a.dir, a.ca, a.caKey, "other-writer", writerURI, x509.ExtKeyUsageServerAuth, 15)
	replaced := c
	replaced.ProviderCertificateFile = otherWriter.CertificateFile
	newSession, _, err := replaced.openProvider(guard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newSession(t.Context(), s); err == nil || reads.Load() != count {
		t.Fatal("different pinned writer was accepted")
	}
	replaced = c
	replaced.BindingClientKeyFile, replaced.BindingClientCertificateFile = broker.KeyFile, broker.CertificateFile
	if _, _, err := replaced.openProvider(guard); err == nil {
		t.Fatal("data broker client could sign for metadata")
	}
}

func TestDatabaseConfiguredWorkloadMatchesInstalledVerifier(t *testing.T) {
	a := newDatabaseReferenceTestAuthority(t)
	var c databaseWorkloadConfiguration
	for i, role := range []referencemeta.DatabaseOwnerRole{referencemeta.DatabaseDeclarationRole, referencemeta.DatabaseProvisionerRole, referencemeta.DatabaseVerifierRole} {
		uri := "spiffe://database.example/" + string(role)
		pair := effectTestCertificate(t, a.dir, a.ca, a.caKey, "peer-"+string(role), uri, x509.ExtKeyUsageClientAuth, int64(20+i))
		c.MetadataPeers = append(c.MetadataPeers, databaseWorkloadCaller{Role: role, URI: uri, CertificateFile: pair.CertificateFile})
		if role == referencemeta.DatabaseVerifierRole {
			c.MetadataVerifier = ReadOwner{Origin: "https://metadata.example", PeerURI: "spiffe://database.example/metadata", TLS: pair}
		}
	}
	if peers, err := c.callers(time.Second); err != nil || len(peers) != 3 {
		t.Fatalf("metadata callers: %v", err)
	}
	for _, edit := range []func(*databaseWorkloadConfiguration){
		func(c *databaseWorkloadConfiguration) { c.MetadataPeers[0].Role = referencemeta.DatabaseVerifierRole },
		func(c *databaseWorkloadConfiguration) { c.MetadataPeers[0] = c.MetadataPeers[2] },
		func(c *databaseWorkloadConfiguration) { c.MetadataPeers[1].URI = c.MetadataPeers[0].URI },
		func(c *databaseWorkloadConfiguration) {
			c.MetadataPeers[2].CertificateFile = a.serving.CertificateFile
			c.MetadataPeers[2].URI = a.peerURI
		},
		func(c *databaseWorkloadConfiguration) { c.MetadataVerifier.TLS = a.client },
	} {
		bad := c
		bad.MetadataPeers = append([]databaseWorkloadCaller(nil), c.MetadataPeers...)
		edit(&bad)
		if _, err := bad.callers(time.Second); err == nil {
			t.Fatal("accepted an unenrolled metadata caller")
		}
	}
}

func TestDatabaseConfiguredWorkloadUsesVerifiedPublicPins(t *testing.T) {
	a := newDatabaseReferenceTestAuthority(t)
	c := databaseWorkloadConfiguration{ServingPinsDirectory: a.dir}
	for i, item := range []struct {
		role      referencemeta.DatabaseOwnerRole
		name, uri string
	}{
		{referencemeta.DatabaseDeclarationRole, "iori-api-to-proxy-client", "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"},
		{referencemeta.DatabaseProvisionerRole, "iori-controller-to-proxy-client", "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy"},
		{referencemeta.DatabaseVerifierRole, "iori-proxy-to-database-metadata-client", "spiffe://iori-kind.local/database-workload/verifier"},
	} {
		pin := sha256.Sum256([]byte(item.name))
		if item.role == referencemeta.DatabaseVerifierRole {
			pair := effectTestCertificate(t, a.dir, a.ca, a.caKey, "database-verifier", item.uri, x509.ExtKeyUsageClientAuth, int64(20+i))
			c.MetadataVerifier = ReadOwner{Origin: "https://metadata.example", PeerURI: "spiffe://database.example/metadata", TLS: pair}
			_, actual, err := databaseWorkloadLeaf(pair.CertificateFile, item.uri, x509.ExtKeyUsageClientAuth)
			if err != nil {
				t.Fatal(err)
			}
			pin = actual
		}
		path := writeFile(t, a.dir, item.name+".spki.sha256", []byte(hex.EncodeToString(pin[:])), 0644)
		c.MetadataPeers = append(c.MetadataPeers, databaseWorkloadCaller{Role: item.role, URI: item.uri, SPKISHA256File: path})
	}
	if peers, err := c.callers(time.Second); err != nil || len(peers) != 3 {
		t.Fatalf("invalid projected callers: %v", err)
	}
	for _, edit := range []func(*databaseWorkloadConfiguration){
		func(c *databaseWorkloadConfiguration) {
			c.MetadataPeers[0].SPKISHA256File = c.MetadataPeers[1].SPKISHA256File
		},
		func(c *databaseWorkloadConfiguration) {
			c.MetadataPeers[1].Role = referencemeta.DatabaseDeclarationRole
		},
		func(c *databaseWorkloadConfiguration) {
			c.MetadataPeers[2].CertificateFile = c.MetadataVerifier.TLS.CertificateFile
		},
		func(c *databaseWorkloadConfiguration) { c.MetadataPeers[0].URI = "spiffe://iori-kind.local/another" },
		func(c *databaseWorkloadConfiguration) { c.MetadataPeers[1].SPKISHA256File = "" },
		func(c *databaseWorkloadConfiguration) { c.MetadataVerifier.TLS = a.client },
		func(c *databaseWorkloadConfiguration) { c.ServingPinsDirectory = "" },
	} {
		bad := c
		bad.MetadataPeers = append([]databaseWorkloadCaller(nil), c.MetadataPeers...)
		edit(&bad)
		if _, err := bad.callers(time.Second); err == nil {
			t.Fatal("accepted unverified caller or conflicting source")
		}
	}
	for i, raw := range []string{strings.Repeat("0", 64), strings.Repeat("A", 64), strings.Repeat("a", 64) + "\n", "ff"} {
		path := writeFile(t, a.dir, "invalid-pin"+strings.Repeat("x", i), []byte(raw), 0644)
		if _, err := databaseProjectedPin(path); err == nil {
			t.Fatal("accepted non-canonical public pin")
		}
	}
}

func TestDatabaseConfiguredWorkloadRejectsUntrustedInputs(t *testing.T) {
	dir := protectedFixtureDir(t)
	for i, body := range []string{
		`{"version":1,"installationId":"install","componentId":"app","serviceAccountId":"sva00000000000000000"}`,
		`{"version":1,"version":1}`, `{"version":1,"guardConfigFile":"../../owner"}`,
	} {
		path := writeFile(t, dir, "bad"+strings.Repeat("x", i), []byte(body), 0644)
		if a, b, release, err := OpenConfiguredDatabaseWorkload(t.Context(), path); err == nil || a != nil || b != nil || release != nil {
			t.Fatal("accepted invalid workload profile")
		}
	}
	c := databaseWorkloadConfiguration{BindingProbeTokenFile: "/issuer/probe", BindingClientCertificateFile: "/issuer/client", BindingClientKeyFile: "/issuer/key", ProviderCertificateFile: "/writer/public",
		Data: databaseDataProfileConfig{KubernetesTokenFile: "/kube/token", ProbeTokenFile: "/data/probe", Lease: DatabaseDataLeaseClientConfig{
			ClientCertificateFile: "/data/client", ClientKeyFile: "/data/key", LeasePublicKeyFile: "/lease/key", ServingCertificateFile: "/lease/server"}}}
	if err := c.distinctCredentials(); err != nil {
		t.Fatal(err)
	}
	c.BindingProbeTokenFile = c.Data.ProbeTokenFile
	if c.distinctCredentials() == nil {
		t.Fatal("binding and data used the same projected JWT")
	}
}
