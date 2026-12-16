//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/regproof"
)

func TestLiveProjectRegistrationRequiresNativeKaname(t *testing.T) {
	fixture, err := Load(writeInstalledFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	policy := fixture.Runtime.Registration
	key := &policy.Keys[0]
	key.LiveProject = &LiveRegistrationProject{ProvisionerProfile: key.Scopes[0].ProvisionerProfile, Kinds: []regproof.Kind{regproof.Application}}
	key.Scopes = nil
	if _, err := policy.load(false); err == nil || !strings.Contains(err.Error(), "native Kaname authority") {
		t.Fatalf("live Project key was accepted without native Kaname: %v", err)
	}
	loaded, err := policy.load(true)
	if err != nil {
		t.Fatal(err)
	}
	if profiles := loaded.Proofs.LiveProjectProfiles(); len(profiles) != 1 || profiles[0] != key.LiveProject.ProvisionerProfile {
		t.Fatalf("unexpected live Project profiles: %v", profiles)
	}
}

func TestNativeOnlyRegistrationRequiresNativeKaname(t *testing.T) {
	fixture, err := Load(writeInstalledFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	legacy := fixture.Runtime.Registration
	policy := RegistrationConfig{
		NativeOnly: true, CatalogRevision: legacy.CatalogRevision,
		ModelRevision: legacy.ModelRevision, ModelDigest: legacy.ModelDigest,
	}
	loaded, err := policy.load(true)
	if err != nil || !loaded.NativeOnly || loaded.CatalogRevision != legacy.CatalogRevision ||
		loaded.ModelRevision != legacy.ModelRevision || loaded.ModelDigest != legacy.ModelDigest ||
		loaded.Proofs != nil || len(loaded.Provisioners) != 0 {
		t.Fatalf("load native-only registration = %+v, %v", loaded, err)
	}
	if _, err := policy.load(false); err == nil || !strings.Contains(err.Error(), "native Kaname authority") {
		t.Fatalf("load native-only registration without Kaname = %v", err)
	}
	for _, test := range []struct {
		name   string
		change func(*RegistrationConfig)
	}{
		{"audience", func(c *RegistrationConfig) { c.Audience = legacy.Audience }},
		{"keys", func(c *RegistrationConfig) { c.Keys = legacy.Keys }},
		{"provisioners", func(c *RegistrationConfig) { c.Provisioners = legacy.Provisioners }},
	} {
		t.Run(test.name, func(t *testing.T) {
			mixed := policy
			test.change(&mixed)
			if _, err := mixed.load(true); err == nil || !strings.Contains(err.Error(), "signed proof") {
				t.Fatalf("load mixed registration profile = %v", err)
			}
		})
	}
}

func TestLoadEmptyControllerCatalog(t *testing.T) {
	cfg, err := Load(writeInstalledFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Runtime.EmptyControllerCatalog = true
	cfg.Runtime.ControllerProfilesFile = ""
	cfg.Runtime.PrivateKaname = KanameAdmission{Audience: "controller"}
	cfg.Runtime.AssignmentProof = AssignmentProof{}
	cfg.Platform.Placement = PlacementConfig{}
	cfg.Platform.Evidence = EvidenceConfig{}

	loaded, err := cfg.LoadRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.EmptyControllerCatalog || loaded.Controllers != nil || loaded.PrivateKaname.TLSConfig != nil ||
		loaded.PrivateKaname.Issuer != loaded.PublicKaname.Issuer || loaded.PrivateKaname.Audience != "controller" || loaded.AssignmentProof != nil {
		t.Fatal("empty controller catalog retained controller credentials or lost its audience")
	}
	if loaded.PublicKaname.TLSConfig == nil || len(loaded.Listeners.PrivateCertificate.Certificate) == 0 ||
		loaded.Listeners.ControllerRoots == nil || loaded.Registration.Proofs == nil {
		t.Fatal("empty controller catalog lost its mTLS listener, public admission, or registration proofs")
	}

	for _, test := range []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{"explicit state required", func(c *Config) { c.Runtime.EmptyControllerCatalog = false }, "requires installed controller service account clients"},
		{"profile file", func(c *Config) { c.Runtime.ControllerProfilesFile = "/unexpected" }, "runtime.emptyControllerCatalog"},
		{"enrollment files", func(c *Config) { c.Runtime.ControllerEnrollmentFiles = []string{} }, "runtime.emptyControllerCatalog"},
		{"client mappings", func(c *Config) { c.Runtime.PrivateKaname.ServiceAccountClients = map[string]string{"a": "b"} }, "runtime.emptyControllerCatalog"},
		{"TLS identity", func(c *Config) { c.Runtime.PrivateKaname.TLS.KeyFile = "/unexpected" }, "runtime.emptyControllerCatalog"},
		{"private endpoint", func(c *Config) { c.Runtime.PrivateKaname.IAMAddress = "kaname.test:9443" }, "runtime.emptyControllerCatalog"},
		{"revocation", func(c *Config) { c.Runtime.PrivateKaname.SessionRevocation = &KanameSessionRevocation{} }, "runtime.emptyControllerCatalog"},
		{"scoped observation", func(c *Config) { c.Runtime.ScopedObservation = &scopedObservationAPIConfig{} }, "runtime.emptyControllerCatalog"},
		{"assignment proof", func(c *Config) { c.Runtime.AssignmentProof = AssignmentProof{Audience: "assignments"} }, "runtime.emptyControllerCatalog"},
		{"trusted build transition", func(c *Config) { c.Runtime.TrustedBuildTransition = &TrustedBuildTransition{} }, "runtime.emptyControllerCatalog"},
		{"placement", func(c *Config) { c.Platform.Placement.Fixed = &FixedPlacementConfig{} }, "runtime.emptyControllerCatalog"},
		{"effect evidence", func(c *Config) { c.Platform.Evidence.ParallelOwners = 1 }, "runtime.emptyControllerCatalog"},
		{"shared audience", func(c *Config) { c.Runtime.PrivateKaname.Audience = c.Runtime.PublicKaname.Audience }, "distinct public and controller admissions"},
		{"listener client roots", func(c *Config) { c.Private.ClientCAFile = "" }, "client trust"},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := cfg
			test.change(&invalid)
			if _, err := invalid.LoadRuntime(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("loadRuntime = %v, want %q", err, test.want)
			}
		})
	}
}
