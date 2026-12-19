//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestDirectWorkloadMaterialMatchesSealedScopeAndBindings(t *testing.T) {
	const installation = "installation-a"
	const appID = "iap-00000000000000001"
	const envID = "ien-00000000000000001"
	const namespaceUID = "fcd28cad-32e4-4065-94c2-5ae7f73ba6ab"
	const serviceAccountUID = "27267dc1-9386-4939-9bd4-f0d7029c1668"
	const configPath = "iori/data/account-a/project-a/" + envID + "/config/icf-00000000000000001/3"
	digest := "sha256:" + strings.Repeat("1", 64)
	caFile, _ := writeInstallationCertificate(t, protectedFixtureDir(t))
	ca, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	signingKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})
	pin := func(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }
	authority := workloadPlanMaterialAuthority{
		ClusterID: "cluster-a", IoriKVMount: "iori", KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test",
		VaultNamespace: "tenant-a", Issuer: "https://kaname.test", KeyID: "issuer-key",
		KanameCADigest: pin(ca), VaultCADigest: pin(ca), SigningKeyDigest: pin(signingKey),
		Subjects: map[string]string{"account-a/" + appID: "service_account:worker"},
	}
	urlBindingDigest := "sha256:" + strings.Repeat("a", 64)
	userBindingDigest := "sha256:" + strings.Repeat("b", 64)
	plan := effectreadback.WorkloadPlan{
		Scope: statusevidence.Scope{Address: store.Address{AccountID: "account-a", ProjectID: "project-a",
			ApplicationID: appID, EnvironmentID: envID}, AssignmentGeneration: 2, SpecRevision: 7},
		ComponentID: "worker", ProfileID: "profile-a", ClusterID: authority.ClusterID, NamespaceUID: namespaceUID,
		ServiceAccountUID: serviceAccountUID, VaultAudience: "urn:vault:worker", LaunchPlanDigest: digest, ProfileDigest: digest,
		DirectDelivery: &effectreadback.DirectDeliveryPlan{ConfigMap: "material", SubjectTokenAudience: "urn:kaname:exchange"},
		Bindings: []statusevidence.Binding{
			{Kind: "config", ID: "icf-00000000000000001", Version: "3", Slot: "CONFIG"},
			{Kind: "database", ID: "db-a", Version: "v1", Slot: "URL"},
			{Kind: "database", ID: "db-a", Version: "v1", Slot: "USER"},
		},
		Render: []effectreadback.WorkloadRenderBinding{
			{Slot: "CONFIG", EnvName: "CONFIG", VaultDataPath: configPath, VaultKVVersion: 1, Key: "url", FileName: "config.json"},
			{Slot: "URL", EnvName: "URL", VaultDataPath: "db/data/credentials", VaultKVVersion: 9223372036854775807, Key: "url", FileName: "db-url.json", DatabaseBindingDigest: urlBindingDigest},
			{Slot: "USER", EnvName: "USER", VaultDataPath: "db/data/credentials", VaultKVVersion: 9223372036854775807, Key: "user", FileName: "db-user.json", DatabaseBindingDigest: userBindingDigest},
		},
	}
	config := workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{
			Version: 1,
			Scope: workloaddelivery.Scope{InstallationID: installation, ClusterID: authority.ClusterID, AccountID: "account-a",
				ProjectID: "project-a", ApplicationID: appID, EnvironmentID: envID, ComponentID: "worker", NamespaceUID: namespaceUID,
				ServiceAccountUID: serviceAccountUID, ProfileID: "profile-a", ProfileDigest: digest, LaunchPlanDigest: digest,
				VaultNamespace: authority.VaultNamespace, AssignmentGeneration: "2", Revision: "7"},
			KanameOrigin: "https://kaname.test:443/", VaultOrigin: authority.VaultOrigin, Issuer: authority.Issuer,
			KeyID: authority.KeyID, SubjectID: "service_account:worker", VaultAudience: plan.VaultAudience, SubjectTokenAudience: plan.DirectDelivery.SubjectTokenAudience,
			Bindings: []workloaddelivery.Binding{
				{Kind: "config", Reference: workloaddelivery.Reference{Path: configPath, Version: "1"}, Key: "url", FileName: "config.json"},
				{Kind: "database", Reference: workloaddelivery.Reference{Path: "db/data/credentials", Version: "9223372036854775807"}, Key: "url", FileName: "db-url.json", DatabaseBindingDigest: urlBindingDigest},
				{Kind: "database", Reference: workloaddelivery.Reference{Path: "db/data/credentials", Version: "9223372036854775807"}, Key: "user", FileName: "db-user.json", DatabaseBindingDigest: userBindingDigest},
			},
		},
		KanameCAFile:        workloaddelivery.InputMount + "/" + workloaddelivery.KanameCAFileName,
		VaultCAFile:         workloaddelivery.InputMount + "/" + workloaddelivery.VaultCAFileName,
		KanamePublicKeyFile: workloaddelivery.InputMount + "/" + workloaddelivery.SigningKeyFileName,
		PodUIDFile:          workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile:       workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
	}
	for _, tc := range []struct {
		name    string
		edit    func(*workloaddelivery.FileConfig, *kubeobserve.DeliveryMaterial)
		allowed bool
	}{
		{name: "exact material", allowed: true},
		{name: "same bindings reordered", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			slices.Reverse(c.Delivery.Bindings)
		}, allowed: true},
		{name: "different physical path", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.Bindings[0].Path = "iori/data/foreign/config"
		}},
		{name: "different pinned database version", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.Bindings[1].Version = "17"
		}},
		{name: "different database binding digest with the same physical path", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.Bindings[1].DatabaseBindingDigest = userBindingDigest
		}},
		{name: "swap keys", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.Bindings[1].Key, c.Delivery.Bindings[2].Key = c.Delivery.Bindings[2].Key, c.Delivery.Bindings[1].Key
		}},
		{name: "different filename", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.Bindings[1].FileName = "other.json"
		}},
		{name: "missing binding", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.Bindings = c.Delivery.Bindings[:1]
		}},
		{name: "different installation", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.Scope.InstallationID = "installation-b"
		}},
		{name: "different revision", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) { c.Delivery.Scope.Revision = "8" }},
		{name: "different UID", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.Scope.ServiceAccountUID = namespaceUID
		}},
		{name: "different Vault namespace", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.Scope.VaultNamespace = "tenant-b"
		}},
		{name: "different Vault audience", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.VaultAudience = "urn:vault:foreign"
		}},
		{name: "different subject token audience", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.SubjectTokenAudience = "urn:kaname:foreign"
		}},
		{name: "different Kaname origin", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.KanameOrigin = "https://foreign.test"
		}},
		{name: "different Vault origin", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.VaultOrigin = "https://foreign.test"
		}},
		{name: "different Kaname subject", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.SubjectID = "service_account:other"
		}},
		{name: "different issuer key ID", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.Delivery.KeyID = "unknown-key"
		}},
		{name: "different projected input path", edit: func(c *workloaddelivery.FileConfig, _ *kubeobserve.DeliveryMaterial) {
			c.AssertionFile = "/unexpected/token"
		}},
		{name: "different trust bytes", edit: func(_ *workloaddelivery.FileConfig, m *kubeobserve.DeliveryMaterial) {
			m.KanameCA = append(slices.Clone(m.KanameCA), '\n')
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config
			cfg.Delivery.Bindings = slices.Clone(config.Delivery.Bindings)
			material := kubeobserve.DeliveryMaterial{KanameCA: ca, VaultCA: ca, SigningKey: signingKey}
			if tc.edit != nil {
				tc.edit(&cfg, &material)
			}
			material.Config, err = json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			approved := plan
			direct := *plan.DirectDelivery
			direct.MaterialDigest = workloaddelivery.MaterialDigest(material.Config, material.KanameCA, material.VaultCA, material.SigningKey)
			approved.DirectDelivery = &direct
			if got := authority.matches(installation, &approved, material); got != tc.allowed {
				t.Fatalf("material accepted = %t, want %t", got, tc.allowed)
			}
		})
	}
	t.Run("native federation pins owner CA and issuer separately from staging", func(t *testing.T) {
		protectedAuthority := authority
		protectedAuthority.ProtectedOwnerOrigin = "https://delivery.test"
		protectedAuthority.ProtectedOwnerCADigest = pin(ca)
		protectedAuthority.KanameCADigest, protectedAuthority.VaultCADigest, protectedAuthority.SigningKeyDigest = "", "", ""
		cfg := config
		cfg.KanameCAFile, cfg.VaultCAFile, cfg.KanamePublicKeyFile = "", "", ""
		cfg.Protected = &workloaddelivery.ProtectedOwner{Origin: protectedAuthority.ProtectedOwnerOrigin,
			FederationTokenAudience: authority.Issuer}
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		approved := plan
		direct := *plan.DirectDelivery
		direct.FederationTokenAudience = authority.Issuer
		direct.MaterialDigest = workloaddelivery.ProtectedMaterialDigest(raw, ca)
		approved.DirectDelivery = &direct
		material := kubeobserve.DeliveryMaterial{Config: raw, OwnerCA: ca}
		if !protectedAuthority.matches(installation, &approved, material) || authority.matches(installation, &approved, material) {
			t.Fatal("native material was not confined to its installed trust profile")
		}
		material.OwnerCA = append(slices.Clone(ca), '\n')
		direct.MaterialDigest = workloaddelivery.ProtectedMaterialDigest(raw, material.OwnerCA)
		if protectedAuthority.matches(installation, &approved, material) {
			t.Fatal("new material digest bypassed the installed owner CA pin")
		}
	})
}

func TestLoadDirectMaterialAuthoritiesChecksProtectedPins(t *testing.T) {
	dir := protectedFixtureDir(t)
	caFile, _ := writeTLSFiles(t, dir)
	tokenFile := writeFile(t, dir, "material-reader.token", []byte("fixture-token"), 0600)
	pin := "sha256:" + strings.Repeat("a", 64)
	const target = "target-a"
	const workload = "account-a/iap-00000000000000001"
	base := workloadPlanMaterialAuthority{
		ClusterID:   "cluster-a",
		Kubernetes:  workloadKubernetesReader{Origin: "https://kubernetes.test", CAFile: caFile, ReadTokenFile: tokenFile},
		IoriKVMount: "iori", KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test", VaultNamespace: "tenant-a",
		Issuer: "https://kaname.test", KeyID: "issuer-key", KanameCADigest: pin, VaultCADigest: pin, SigningKeyDigest: pin,
	}
	for _, tc := range []struct {
		name, subject, keyPin string
		fence, valid          bool
	}{
		{name: "trusted profile", subject: "service_account:worker", keyPin: pin, fence: true, valid: true},
		{name: "invalid subject", subject: "user:worker", keyPin: pin, fence: true},
		{name: "unconfigured fence", subject: "service_account:worker", keyPin: pin},
		{name: "missing key pin", subject: "service_account:worker", fence: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := base
			entry.SigningKeyDigest = tc.keyPin
			entry.Subjects = map[string]string{workload: tc.subject}
			config := map[string]any{
				"installationId":  "installation-a",
				"directMaterials": map[string]workloadPlanMaterialAuthority{target: entry},
			}
			if tc.fence {
				config["fenceOwners"] = map[string]ReadOwner{target: {}}
			}
			raw, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			var decoded workloadPlanOwnerConfiguration
			if err := decodeStrictJSON(raw, &decoded, "workload plan owner configuration"); err != nil {
				t.Fatal(err)
			}
			readers, err := decoded.loadDirectMaterials(time.Second)
			if (err == nil && readers[target] != nil) != tc.valid {
				t.Fatalf("load direct material readers: %v", err)
			}
		})
	}
}
