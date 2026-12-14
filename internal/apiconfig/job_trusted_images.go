// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedimage"
)

func loadJobTrustedImages(cfg *RegistryConfig, installation string, address store.Address, budget time.Duration,
	reserved []string, upstreamTLS ...MTLS) (controllertarget.JobTrustedImageChecker, func(), error) {
	if cfg == nil {
		return nil, func() {}, nil
	}
	if cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > budget || len(cfg.EnvironmentProfiles) != 1 || cfg.DefaultProfileID != "" {
		return nil, nil, errors.New("trusted Job image registry requires one exact Environment and a bounded timeout")
	}
	binding := cfg.EnvironmentProfiles[0]
	profile := cfg.Profiles[binding.ProfileID]
	if (store.Address{AccountID: binding.AccountID, ProjectID: binding.ProjectID, ApplicationID: binding.ApplicationID,
		EnvironmentID: binding.EnvironmentID}) != address || profile.TrustedBuild == nil || profile.TrustedBuildDigest == "" {
		return nil, nil, errors.New("trusted Job image registry requires an exact Environment policy profile and digest")
	}
	reserved = slices.Clone(reserved)
	for _, material := range upstreamTLS {
		peer, err := jobRegistryClientIdentity(material)
		if err != nil {
			return nil, nil, err
		}
		reserved = append(reserved, peer)
	}
	for _, owner := range cfg.Registries {
		peer, err := jobRegistryClientIdentity(owner.TLS)
		if err != nil {
			return nil, nil, err
		}
		if peer == owner.PeerURI || slices.Contains(reserved, peer) || slices.Contains(reserved, owner.PeerURI) {
			return nil, nil, errors.New("trusted Job image registry requires separate client and server identities")
		}
	}
	profiles := Config{InstallationID: installation, Platform: PlatformConfig{Registry: *cfg}}
	client, err := profiles.LoadRegistry()
	if err != nil {
		return nil, nil, err
	}
	return trustedimage.New(client), client.Close, nil
}

func jobRegistryClientIdentity(material MTLS) (string, error) {
	parsed, err := material.Load()
	if err != nil {
		return "", err
	}
	leaf := parsed.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 || !ownerhttp.ValidPeerURI(leaf.URIs[0].String()) {
		return "", errors.New("trusted Job image registry requires exact SPIFFE identities")
	}
	return leaf.URIs[0].String(), nil
}

func (cfg jobEffectConfiguration) loadTransitionVerifier() (*fenceproof.TransitionVerifier, error) {
	profile := cfg.TransitionProofs
	if profile == nil {
		return nil, nil
	}
	if profile.Audience != cfg.Proofs.Audience {
		return nil, errors.New("Job transition and assignment proof verifiers require the same barrier audience")
	}
	for _, key := range profile.Keys {
		if slices.ContainsFunc(cfg.Proofs.Keys, func(ordinary ProofKey[FenceScope]) bool {
			return ordinary.PublicKey == key.PublicKey || (ordinary.Issuer == key.Issuer && ordinary.KeyID == key.KeyID)
		}) {
			return nil, errors.New("Job transition and assignment proof verifiers require separate Ed25519 keys")
		}
	}
	keys, err := profile.loadKeys()
	if err != nil {
		return nil, err
	}
	return fenceproof.NewTransitionVerifier(cfg.InstallationID, profile.Audience, keys)
}
