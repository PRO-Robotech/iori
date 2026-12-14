//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestInstalledProjectionMetadataUsesScopedJournalAndSeparateCredentials(t *testing.T) {
	config, loaded := scopedObservationTestConfig(t)
	loaded.PrivateKaname.Audience = "https://iori.site.test/private"
	loaded.Vault.InstallationID = config.InstallationID
	loaded.Vault.Transport.Endpoint = vaultkv.Endpoint{Origin: "https://vault.site.test", KVMount: "config", AuthMode: vaultkv.AuthProtectedOAuth}
	options := config.Runtime.ScopedObservation
	scoped := options.Slots[0]
	projection, effect := scoped.Profile, scoped.Profile
	projection.PeerURI, projection.ClientID = "spiffe://site.test/metadata-projection-client", "metadata-projection-client"
	effect.PeerURI, effect.ClientID = "spiffe://site.test/metadata-effect-client", "metadata-effect-client"
	for _, peer := range []apigrpc.ControllerProfile{effect, projection} {
		loaded.PrivateKaname.ServiceAccountClients[peer.ClientID] = scoped.Target.ControllerID
	}
	profiles, err := json.Marshal(controllerProfilesDocument{Version: 1, InstallationID: config.InstallationID,
		Profiles: []apigrpc.ControllerProfile{scoped.Profile, projection, effect}})
	if err != nil {
		t.Fatal(err)
	}
	loaded.Controllers, err = LoadControllerProfiles(config.InstallationID,
		writeFile(t, protectedFixtureDir(t), "metadata-profiles.json", profiles, 0400))
	if err != nil {
		t.Fatal(err)
	}
	opening := scoped.Opening
	opening.CoordinatorURI = "spiffe://site.test/metadata-projection-receipt"
	opening.Steps = nil
	roles := []string{"effect", "plan", "effect", "projection", "effect", "plan", "effect"}
	seeds := map[string]byte{"effect": 71, "plan": 72, "projection": 73}
	for i, role := range roles {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seeds[role]}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		step := scopedObservationStepConfig{Role: role, OwnerURI: "spiffe://site.test/metadata-" + role + "-receipt",
			KeyID: "metadata-" + role + "-key", PublicKey: base64.RawURLEncoding.EncodeToString(key)}
		if i > 0 {
			step.Predecessors = []int{i}
		}
		opening.Steps = append(opening.Steps, step)
	}
	metadata := projectionMetadataAPISlot{ID: "metadata-a", Target: scoped.Target, Opening: opening,
		Projection: scopedObservationProjectionConfig{Profile: projection, PeerKeySHA256: strings.Repeat("1", 64)},
		Effect:     scopedObservationProjectionConfig{Profile: effect, PeerKeySHA256: strings.Repeat("2", 64)},
		Plan: scopedObservationMetadataConfig{PeerURI: "spiffe://site.test/metadata-plan-client", OwnerURI: opening.Steps[1].OwnerURI,
			PeerKeySHA256: strings.Repeat("3", 64)},
		EffectOwnerID: "effect-a", ProfileID: "profile-a", ProfileDigest: "sha256:" + strings.Repeat("a", 64),
		NamespaceUID: "40000000-0000-4000-8000-000000000001", ServiceAccountUID: "40000000-0000-4000-8000-000000000002",
		ServiceAccountID: "app-a", ClientID: "workload-a", KVMount: "workload-config", VaultAudience: "https://vault.site.test/deployment",
	}
	options.ProjectionMetadata = []projectionMetadataAPISlot{metadata}
	stock, _, installed, release, err := config.loadScopedObservation(t.Context(), loaded)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	if len(stock) != 1 || len(installed) != 1 || installed[0].Lifecycle.ID != metadata.ID ||
		installed[0].Lifecycle.Profile != projection || installed[0].Lifecycle.Participants.EffectProfile != effect ||
		any(installed[0].Lifecycle.Participants.Journal) != any(stock[0].Journal) ||
		installed[0].Slots != uint8(options.Journal.Slots) || installed[0].Lifecycle.Vault.KVMount != metadata.KVMount {
		t.Fatal("Projection metadata did not use the installed participants, native journal and Vault profile")
	}
	for _, tc := range []struct {
		name   string
		change func(*projectionMetadataAPISlot)
	}{
		{"projection and effect use the same TLS pin", func(s *projectionMetadataAPISlot) { s.Effect.PeerKeySHA256 = s.Projection.PeerKeySHA256 }},
		{"unknown effect OAuth enrollment", func(s *projectionMetadataAPISlot) { s.Effect.Profile.ClientID = "unknown" }},
		{"wrong ACL predecessor", func(s *projectionMetadataAPISlot) { s.Opening.Steps[3].Predecessors = []int{1} }},
		{"Plan signer changes between reads", func(s *projectionMetadataAPISlot) { s.Opening.Steps[5].KeyID = "replacement" }},
		{"shared legacy receipt key", func(s *projectionMetadataAPISlot) {
			for _, step := range []int{0, 2, 4, 6} {
				s.Opening.Steps[step].PublicKey = scoped.Opening.Steps[0].PublicKey
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changedOptions := *options
			changed := metadata
			changed.Opening.Steps = slices.Clone(opening.Steps)
			tc.change(&changed)
			changedOptions.ProjectionMetadata = []projectionMetadataAPISlot{changed}
			input := config
			input.Runtime.ScopedObservation = &changedOptions
			if _, _, metadata, release, err := input.loadScopedObservation(t.Context(), loaded); err == nil || len(metadata) != 0 || release != nil {
				t.Fatalf("invalid metadata enrollment started: %v", err)
			}
		})
	}
}
