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
	"math"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const deliveryMatchInstallation = "installation-a"

func TestDeliveryMaterialFingerprint(t *testing.T) {
	ca, signingKey := deliveryMatchTrust(t)
	for _, tc := range []struct {
		name      string
		edit      func(*deliveryMatchFixture)
		wantMatch bool
		afterSeal func(*deliveryMatchFixture)
	}{
		{name: "legacy", wantMatch: true},
		{name: "protected", edit: (*deliveryMatchFixture).useProtected, wantMatch: true},
		{name: "accepted migration on protected job", edit: (*deliveryMatchFixture).useJobMigration, wantMatch: true},
		{name: "reordered bindings and equivalent origins", edit: func(f *deliveryMatchFixture) {
			f.useProtected()
			slices.Reverse(f.config.Delivery.Bindings)
			f.config.Delivery.KanameOrigin = "https://kaname.test:443/"
			f.config.Delivery.VaultOrigin = "https://vault.test:443/"
		}, wantMatch: true},
		{name: "empty binding set", edit: func(f *deliveryMatchFixture) {
			f.plan.Bindings = f.plan.Bindings[:0]
			f.plan.Render = f.plan.Render[:0]
			f.config.Delivery.Bindings = f.config.Delivery.Bindings[:0]
		}, wantMatch: true},
		{name: "full database version", edit: (*deliveryMatchFixture).useDatabaseBinding, wantMatch: true},
		{name: "changed database version", edit: func(f *deliveryMatchFixture) {
			f.useDatabaseBinding()
			f.config.Delivery.Bindings[0].Version = "9223372036854775806"
		}},
		{name: "changed database digest", edit: func(f *deliveryMatchFixture) {
			f.useDatabaseBinding()
			f.config.Delivery.Bindings[0].DatabaseBindingDigest = matchFixturePin([]byte("different database binding"))
		}},
		{name: "changed binding path", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.Bindings[0].Path = "iori/data/other/config"
		}},
		{name: "changed binding key", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.Bindings[0].Key = "other"
		}},
		{name: "duplicate observed files", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.Bindings[1] = f.config.Delivery.Bindings[0]
		}},
		{name: "duplicate approved files", edit: func(f *deliveryMatchFixture) {
			f.plan.Render[1].FileName = f.plan.Render[0].FileName
		}},
		{name: "changed namespace UID", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.Scope.NamespaceUID = f.config.Delivery.Scope.ServiceAccountUID
		}},
		{name: "changed service account UID", edit: func(f *deliveryMatchFixture) {
			f.plan.ServiceAccountUID = f.plan.NamespaceUID
		}},
		{name: "changed installation", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.Scope.InstallationID = "installation-b"
		}},
		{name: "changed revision", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.Scope.Revision = "8"
		}},
		{name: "changed vault namespace", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.Scope.VaultNamespace = "tenant-b"
		}},
		{name: "changed Kaname origin", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.KanameOrigin = "https://other.test"
		}},
		{name: "changed protected owner origin", edit: func(f *deliveryMatchFixture) {
			f.useProtected()
			f.config.Protected.Origin = "https://other.test"
		}},
		{name: "changed Vault audience", edit: func(f *deliveryMatchFixture) {
			f.plan.VaultAudience = "urn:vault:other"
		}},
		{name: "changed subject audience", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.SubjectTokenAudience = "urn:kaname:other"
		}},
		{name: "changed federation audience", edit: func(f *deliveryMatchFixture) {
			f.useProtected()
			f.config.Protected.FederationTokenAudience = "urn:federation:other"
		}},
		{name: "changed issuer", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.Issuer = "https://other.test"
		}},
		{name: "changed key id", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.KeyID = "other-key"
		}},
		{name: "changed subject", edit: func(f *deliveryMatchFixture) {
			f.config.Delivery.SubjectID = "service_account:other"
		}},
		{name: "changed mounted path", edit: func(f *deliveryMatchFixture) {
			f.config.AssertionFile = "/other/token"
		}},
		{name: "changed migration approval", edit: func(f *deliveryMatchFixture) {
			f.useJobMigration()
			f.config.Delivery.JobMigration.ApprovalDigest = matchFixturePin([]byte("different migration decision"))
		}},
		{name: "migration on a workload", edit: func(f *deliveryMatchFixture) {
			f.useJobMigration()
			f.plan.Target.Kind = "workloads"
		}},
		{name: "changed legacy CA bytes", edit: func(f *deliveryMatchFixture) {
			f.material.KanameCA = append(slices.Clone(f.material.KanameCA), '\n')
		}},
		{name: "changed protected CA bytes", edit: func(f *deliveryMatchFixture) {
			f.useProtected()
			f.material.OwnerCA = append(slices.Clone(f.material.OwnerCA), '\n')
		}},
		{name: "invalid legacy key with matching byte pin", edit: func(f *deliveryMatchFixture) {
			f.material.SigningKey = []byte("invalid RSA key")
			f.authority.SigningKeyDigest = matchFixturePin(f.material.SigningKey)
		}},
		{name: "invalid protected CA with matching byte pin", edit: func(f *deliveryMatchFixture) {
			f.useProtected()
			f.material.OwnerCA = []byte("invalid CA")
			f.authority.ProtectedOwnerCADigest = matchFixturePin(f.material.OwnerCA)
		}},
		{name: "approved framed digest binds exact JSON bytes", afterSeal: func(f *deliveryMatchFixture) {
			f.material.Config = append(f.material.Config, '\n')
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDeliveryMatchFixture(ca, signingKey)
			if tc.edit != nil {
				tc.edit(&f)
			}
			f.seal(t)
			if tc.afterSeal != nil {
				tc.afterSeal(&f)
			}
			expected, approved := expectedDeliveryMaterial(deliveryMatchInstallation, f.authority, &f.plan)
			observed, valid := observedDeliveryMaterial(f.material, f.plan.DirectDelivery.MaterialDigest)
			if matched := approved && valid && expected == observed; matched != tc.wantMatch {
				t.Fatalf("material match = %t, want %t (approved = %t, valid observation = %t)", matched, tc.wantMatch, approved, valid)
			}
		})
	}
}

type deliveryMatchFixture struct {
	authority workloadPlanMaterialAuthority
	plan      effectreadback.WorkloadPlan
	config    workloaddelivery.FileConfig
	material  kubeobserve.DeliveryMaterial
}

func newDeliveryMatchFixture(ca, signingKey []byte) deliveryMatchFixture {
	const (
		app       = "iap-00000000000000001"
		env       = "ien-00000000000000001"
		namespace = "fcd28cad-32e4-4065-94c2-5ae7f73ba6ab"
		service   = "27267dc1-9386-4939-9bd4-f0d7029c1668"
		path      = "iori/data/account-a/project-a/" + env + "/config/icf-00000000000000001/3"
	)
	profile := matchFixturePin([]byte("profile"))
	launch := matchFixturePin([]byte("launch"))
	authority := workloadPlanMaterialAuthority{
		ClusterID: "cluster-a", IoriKVMount: "iori", KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test",
		VaultNamespace: "tenant-a", Issuer: "https://kaname.test", KeyID: "issuer-key",
		KanameCADigest: matchFixturePin(ca), VaultCADigest: matchFixturePin(ca), SigningKeyDigest: matchFixturePin(signingKey),
		Subjects: map[string]string{"account-a/" + app: "service_account:worker"},
	}
	plan := effectreadback.WorkloadPlan{
		Scope: statusevidence.Scope{Address: store.Address{AccountID: "account-a", ProjectID: "project-a",
			ApplicationID: app, EnvironmentID: env}, AssignmentGeneration: 2, SpecRevision: 7},
		Target: store.FenceTarget{Kind: "workloads", TargetID: "target-a"}, ClusterID: authority.ClusterID,
		ComponentID: "worker", ProfileID: "profile-a", NamespaceUID: namespace, ServiceAccountUID: service,
		VaultAudience: "urn:vault:worker", LaunchPlanDigest: launch, ProfileDigest: profile,
		DirectDelivery: &effectreadback.DirectDeliveryPlan{ConfigMap: "material", SubjectTokenAudience: "urn:kaname:exchange"},
		Bindings: []statusevidence.Binding{
			{Kind: "config", ID: "icf-00000000000000001", Version: "3", Slot: "URL"},
			{Kind: "config", ID: "icf-00000000000000001", Version: "3", Slot: "USER"},
		},
		Render: []effectreadback.WorkloadRenderBinding{
			effectreadback.NewWorkloadRenderBinding("URL", path, 1, "url", "config-url.json"),
			effectreadback.NewWorkloadRenderBinding("USER", path, 1, "user", "config-user.json"),
		},
	}
	config := workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{
			Version: 1,
			Scope: workloaddelivery.Scope{InstallationID: deliveryMatchInstallation, ClusterID: "cluster-a", AccountID: "account-a",
				ProjectID: "project-a", ApplicationID: app, EnvironmentID: env, ComponentID: "worker", NamespaceUID: namespace,
				ServiceAccountUID: service, ProfileID: "profile-a", ProfileDigest: profile, LaunchPlanDigest: launch,
				VaultNamespace: "tenant-a", AssignmentGeneration: "2", Revision: "7"},
			KanameOrigin: "https://kaname.test", VaultOrigin: "https://vault.test", Issuer: "https://kaname.test", KeyID: "issuer-key",
			SubjectID: "service_account:worker", VaultAudience: "urn:vault:worker", SubjectTokenAudience: "urn:kaname:exchange",
			Bindings: []workloaddelivery.Binding{
				{Kind: "config", Reference: workloaddelivery.Reference{Path: path, Version: "1"}, Key: "url", FileName: "config-url.json"},
				{Kind: "config", Reference: workloaddelivery.Reference{Path: path, Version: "1"}, Key: "user", FileName: "config-user.json"},
			},
		},
		KanameCAFile:        workloaddelivery.InputMount + "/" + workloaddelivery.KanameCAFileName,
		VaultCAFile:         workloaddelivery.InputMount + "/" + workloaddelivery.VaultCAFileName,
		KanamePublicKeyFile: workloaddelivery.InputMount + "/" + workloaddelivery.SigningKeyFileName,
		PodUIDFile:          workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile:       workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
	}
	return deliveryMatchFixture{authority: authority, plan: plan, config: config,
		material: kubeobserve.DeliveryMaterial{KanameCA: ca, VaultCA: ca, SigningKey: signingKey}}
}

func (f *deliveryMatchFixture) useProtected() {
	f.authority.ProtectedOwnerOrigin = "https://owner.test"
	f.authority.ProtectedOwnerCADigest = f.authority.KanameCADigest
	f.authority.KanameCADigest, f.authority.VaultCADigest, f.authority.SigningKeyDigest = "", "", ""
	f.plan.DirectDelivery.FederationTokenAudience = f.authority.Issuer
	f.config.Protected = &workloaddelivery.ProtectedOwner{
		Origin: "https://owner.test", FederationTokenAudience: "https://kaname.test",
	}
	f.config.KanameCAFile, f.config.VaultCAFile, f.config.KanamePublicKeyFile = "", "", ""
	f.material = kubeobserve.DeliveryMaterial{OwnerCA: f.material.KanameCA}
}

func (f *deliveryMatchFixture) useJobMigration() {
	f.useProtected()
	f.plan.Target.Kind = "jobs"
	migration := workloaddelivery.JobMigrationSelection{
		DecisionID: "fcd28cad-32e4-4065-94c2-5ae7f73ba6ab", ApprovalDigest: matchFixturePin([]byte("migration decision")),
	}
	f.plan.DirectDelivery.JobMigration = migration
	f.config.Delivery.JobMigration = migration
}

func (f *deliveryMatchFixture) useDatabaseBinding() {
	const path = "db/data/credentials"
	const slot = "URL"
	digest := matchFixturePin([]byte("database binding"))
	f.plan.Bindings[0] = statusevidence.Binding{Kind: "database", ID: "db-a", Version: "v1", Slot: slot}
	f.plan.Render[0] = effectreadback.NewWorkloadRenderBinding(slot, path, math.MaxInt64, "url", "database-url.json")
	f.plan.Render[0].DatabaseBindingDigest = digest
	f.config.Delivery.Bindings[0] = workloaddelivery.Binding{
		Kind: "database", Reference: workloaddelivery.Reference{Path: path, Version: "9223372036854775807"},
		Key: "url", FileName: "database-url.json", DatabaseBindingDigest: digest,
	}
}

// Seal the exact bytes after each edit to exercise the other comparisons
// independently of the approved whole-material digest.
func (f *deliveryMatchFixture) seal(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.config)
	if err != nil {
		t.Fatal(err)
	}
	f.material.Config = raw
	if f.config.Protected != nil {
		f.plan.DirectDelivery.MaterialDigest = workloaddelivery.ProtectedMaterialDigest(raw, f.material.OwnerCA)
	} else {
		f.plan.DirectDelivery.MaterialDigest = workloaddelivery.MaterialDigest(raw, f.material.KanameCA, f.material.VaultCA, f.material.SigningKey)
	}
}

func deliveryMatchTrust(t *testing.T) (ca, signingKey []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})
}

func matchFixturePin(raw []byte) string {
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("sha256:%x", sum)
}
