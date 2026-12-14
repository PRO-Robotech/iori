//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestInstalledScopedGuardPinsDedicatedProfileAndDeliveryProof(t *testing.T) {
	config, loaded := scopedObservationTestConfig(t)
	loaded.PrivateKaname.Issuer = "https://iam.site.test"
	loaded.PrivateKaname.Audience = "https://iori.site.test/private"
	loaded.Vault.InstallationID = config.InstallationID
	loaded.Vault.Transport.Endpoint = vaultkv.Endpoint{Origin: "https://vault.site.test", KVMount: "config", AuthMode: vaultkv.AuthProtectedOAuth}
	slot := &config.Runtime.ScopedObservation.Slots[0]
	profile := slot.Profile
	profile.PeerURI, profile.ClientID = slot.Opening.CoordinatorURI, "guard-client"
	loaded.PrivateKaname.ServiceAccountClients[profile.ClientID] = slot.Target.ControllerID
	profiles, err := json.Marshal(controllerProfilesDocument{Version: 1, InstallationID: config.InstallationID,
		Profiles: []apigrpc.ControllerProfile{slot.Profile, profile}})
	if err != nil {
		t.Fatal(err)
	}
	loaded.Controllers, err = LoadControllerProfiles(config.InstallationID,
		writeFile(t, protectedFixtureDir(t), "guard-profiles.json", profiles, 0400))
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{78}, ed25519.SeedSize))
	slot.Guard = &scopedObservationGuardConfig{
		Profile: profile, EffectOwnerID: "effect-a", KVMount: "workload-config", VaultAudience: "https://vault.site.test/deployment",
		Proof: scopedGuardProofConfig{
			ProfileID: "profile-a", ProfileDigest: "sha256:" + strings.Repeat("a", 64), Audience: "delivery-route-a",
			Key: VaultRoleKey{Issuer: "delivery-owner-a", KeyID: "workload-proof-key",
				PublicKey: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))},
		},
	}
	effects, guards, _, closeScoped, err := config.loadScopedObservation(t.Context(), loaded)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := closeScoped(); err != nil {
			t.Error(err)
		}
	})
	if len(effects) != 1 || len(guards) != 1 || guards[0].SlotID != effects[0].ID || guards[0].Profile != profile ||
		guards[0].Coordinator.Targets != nil || any(guards[0].Coordinator.Journal) != any(effects[0].Journal) ||
		guards[0].Coordinator.Key.OwnerID != slot.Guard.EffectOwnerID ||
		guards[0].Proofs.Endpoint().KVMount != slot.Guard.KVMount {
		t.Fatal("Guard did not use its exact slot, verifier and stock journal")
	}

	t.Run("same signed scope under another slot", func(t *testing.T) {
		other := *slot
		other.ID, other.Guard = "aliased-slot", nil
		options := *config.Runtime.ScopedObservation
		options.Slots = []scopedObservationSlot{other, *slot}
		input := config
		input.Runtime.ScopedObservation = &options
		if effects, guards, _, release, err := input.loadScopedObservation(t.Context(), loaded); err == nil ||
			!strings.Contains(err.Error(), "unambiguous signed slot scope") || len(effects) != 0 || len(guards) != 0 || release != nil {
			t.Fatalf("duplicate immutable signed scope was not rejected: %v", err)
		}
	})

	for _, tc := range []struct {
		name   string
		change func(*scopedObservationGuardConfig)
	}{
		{"effect client", func(g *scopedObservationGuardConfig) { g.Profile.ClientID = slot.Profile.ClientID }},
		{"effect peer", func(g *scopedObservationGuardConfig) { g.Profile.PeerURI = slot.Profile.PeerURI }},
		{"unknown live profile", func(g *scopedObservationGuardConfig) { g.Profile.ClientID = "missing-client" }},
		{"private audience at Vault", func(g *scopedObservationGuardConfig) { g.VaultAudience = loaded.PrivateKaname.Audience }},
		{"opening key", func(g *scopedObservationGuardConfig) { g.Proof.Key.PublicKey = slot.Opening.PublicKey }},
		{"effect receipt key", func(g *scopedObservationGuardConfig) { g.Proof.Key.PublicKey = slot.Opening.Steps[0].PublicKey }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := *slot.Guard
			tc.change(&changed)
			options := *config.Runtime.ScopedObservation
			slotCopy := *slot
			slotCopy.Guard = &changed
			options.Slots = []scopedObservationSlot{slotCopy}
			input := config
			input.Runtime.ScopedObservation = &options
			if effects, guards, _, release, err := input.loadScopedObservation(t.Context(), loaded); err == nil ||
				len(effects) != 0 || len(guards) != 0 || release != nil {
				t.Fatalf("accepted invalid Guard profile: %v", err)
			}
		})
	}
}
