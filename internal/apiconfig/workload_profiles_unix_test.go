//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestLoadProfileAuthoritiesPinsDedicatedPlanReader(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, _ := writeInstallationCertificate(t, dir)
	const inspector = "spiffe://fixture.test/profile/plan-read"
	const status = "spiffe://fixture.test/iori/status"
	const publisher = "spiffe://fixture.test/workload/publish"
	cert, key := writeProfilePlanIdentity(t, inspector)
	kubeRead := writeFile(t, dir, "kube-read", []byte("synthetic.kube.token"), 0600)
	vaultRead := writeFile(t, dir, "vault-read", []byte("synthetic.vault.token"), 0600)
	entry := workloadProfileAuthority{
		TargetID: "target-1", ClusterID: "cluster-1",
		PlanOwner:  ReadOwner{Origin: "https://plans.test", PeerURI: "spiffe://fixture.test/profile/owner", TLS: MTLS{CertificateFile: cert, KeyFile: key, CAFile: ca}},
		Kubernetes: workloadKubernetesReader{Origin: "https://kubernetes.test", CAFile: ca, ReadTokenFile: kubeRead},
		Vault: &workloadVaultReader{Origin: "https://vault.test", KubernetesMount: "kubernetes-cluster1", KVMounts: []string{"iori", "db"}, IoriKVMount: "iori",
			CAFile: ca, ReadTokenFile: vaultRead, MaxTokenTTL: Duration(5 * time.Minute)},
	}
	config := workloadReadbackConfiguration{InstallationID: "installation", Reader: workloadReadbackListener{CallerURI: status},
		Publisher: workloadReadbackListener{CallerURI: publisher}, ProfileAuthorities: []workloadProfileAuthority{entry}}
	profiles, closeProfiles, err := config.loadProfileAuthorities(time.Second)
	if err != nil || len(profiles) != 1 || profiles[entry.TargetID] == nil {
		t.Fatalf("approved profile configuration: %v", err)
	}
	closeProfiles()

	for _, tc := range []struct {
		name string
		edit func(*workloadReadbackConfiguration)
	}{
		{name: "status certificate", edit: func(c *workloadReadbackConfiguration) { c.Reader.CallerURI = inspector }},
		{name: "publisher certificate", edit: func(c *workloadReadbackConfiguration) { c.Publisher.CallerURI = inspector }},
		{name: "multiple certificate URIs", edit: func(c *workloadReadbackConfiguration) {
			c.ProfileAuthorities[0].PlanOwner.TLS.CertificateFile, c.ProfileAuthorities[0].PlanOwner.TLS.KeyFile = writeProfilePlanIdentity(t, inspector, status)
		}},
		{name: "foreign client identity scheme", edit: func(c *workloadReadbackConfiguration) {
			c.ProfileAuthorities[0].PlanOwner.TLS.CertificateFile, c.ProfileAuthorities[0].PlanOwner.TLS.KeyFile = writeProfilePlanIdentity(t, "https://fixture.test/profile/plan-read")
		}},
		{name: "no Vault token lifetime bound", edit: func(c *workloadReadbackConfiguration) { c.ProfileAuthorities[0].Vault.MaxTokenTTL = 0 }},
		{name: "Iori mount outside allowed list", edit: func(c *workloadReadbackConfiguration) { c.ProfileAuthorities[0].Vault.IoriKVMount = "other" }},
		{name: "duplicate target", edit: func(c *workloadReadbackConfiguration) {
			c.ProfileAuthorities = append(c.ProfileAuthorities, entry)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := config
			changed.ProfileAuthorities = []workloadProfileAuthority{entry}
			vault := *entry.Vault
			changed.ProfileAuthorities[0].Vault = &vault
			tc.edit(&changed)
			profiles, closeRejected, err := changed.loadProfileAuthorities(time.Second)
			if closeRejected != nil {
				defer closeRejected()
			}
			if err == nil || profiles != nil {
				t.Fatalf("invalid profile authority configuration accepted: %v", err)
			}
		})
	}
}

func TestWorkloadPlanPathsBindVaultLocationsToExactLogicalVersion(t *testing.T) {
	const canonical = "iori/data/account-1/project-1/ien-00000000000000001/config/icf-00000000000000001/2"
	const database = "db/data/native/database"
	digest := "sha256:" + strings.Repeat("b", 64)
	plan := &effectreadback.WorkloadPlan{
		Scope: statusevidence.Scope{Address: store.Address{AccountID: "account-1", ProjectID: "project-1",
			ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}},
		Bindings: []statusevidence.Binding{{Kind: "config", ID: "icf-00000000000000001", Version: "2", Slot: "SETTINGS"},
			{Kind: "database", ID: "provider", Version: "v1", Slot: "DATABASE_URL"}},
		Render: []effectreadback.WorkloadRenderBinding{
			{Slot: "DATABASE_URL", VaultDataPath: database, VaultKVVersion: 17, DatabaseBindingDigest: digest},
			{Slot: "SETTINGS", VaultDataPath: canonical, VaultKVVersion: 1},
		},
	}
	if paths, ok := workloadPlanPaths(plan, "iori"); !ok || !slices.Equal(paths, []string{canonical}) {
		t.Fatalf("expected only the path in the workload namespace: %v %v", paths, ok)
	}
	for _, path := range []string{
		"iori/data/other-account/project-1/ien-00000000000000001/config/icf-00000000000000001/2",
		"iori/data/account-1/project-1/ien-00000000000000002/config/icf-00000000000000001/2",
		"iori/data/account-1/project-1/ien-00000000000000001/config/icf-00000000000000001/3",
		"db/data/account-1/project-1/ien-00000000000000001/config/icf-00000000000000001/2",
		"other/data/account-1/project-1/ien-00000000000000001/config/icf-00000000000000001/2",
	} {
		plan.Render[1].VaultDataPath = path
		if paths, ok := workloadPlanPaths(plan, "iori"); ok || paths != nil {
			t.Fatalf("foreign KV path accepted: %s", path)
		}
	}
	plan.Render[1].VaultDataPath = canonical
	for i, binding := range plan.Render {
		plan.Render[i].VaultKVVersion = 0
		if _, ok := workloadPlanPaths(plan, "iori"); ok {
			t.Fatalf("accepted an unpinned KV version for %s", binding.Slot)
		}
		plan.Render[i] = binding
	}
	plan.Render[0].DatabaseBindingDigest = ""
	if _, ok := workloadPlanPaths(plan, "iori"); ok {
		t.Fatal("accepted a database path without the binding digest")
	}
	plan.Render[0].DatabaseBindingDigest = digest
	plan.Render[1].VaultKVVersion = 2
	if _, ok := workloadPlanPaths(plan, "iori"); ok {
		t.Fatal("accepted a later physical version of an immutable Iori value")
	}
}

func writeProfilePlanIdentity(t *testing.T, uris ...string) (string, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	for _, uri := range uris {
		parsed, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		cert.URIs = append(cert.URIs, parsed)
	}
	certificate, err := x509.CreateCertificate(rand.Reader, &cert, &cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := protectedFixtureDir(t)
	return writeFile(t, dir, "client.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}), 0600),
		writeFile(t, dir, "client-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600)
}
