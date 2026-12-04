// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

type vaultRoleOwnerConfiguration struct {
	Version          int                      `json:"version"`
	Listen           ControllerListener       `json:"listen"`
	InstallationID   string                   `json:"installationId"`
	CallerURI        string                   `json:"callerUri"`
	ExchangeCaller   string                   `json:"exchangeCaller"`
	ExchangeAudience string                   `json:"exchangeAudience"`
	Projects         []vaultgrant.RoleProject `json:"projects"`
	SigningKey       VaultMetadataKey         `json:"signingKey"`
	Timeout          Duration                 `json:"timeout"`
	Vault            vaultRoleOwnerUpstream   `json:"vault"`
}

type vaultRoleOwnerUpstream struct {
	Origin              string `json:"origin"`
	Namespace           string `json:"namespace"`
	JWTMount            string `json:"jwtMount"`
	KVMount             string `json:"kvMount"`
	CAFile              string `json:"caFile"`
	ReadTokenFile       string `json:"readTokenFile"`
	ProfileDigest       string `json:"profileDigest"`
	Audience            string `json:"audience"`
	TokenTTL            int    `json:"tokenTtlSeconds"`
	TokenExplicitMaxTTL int    `json:"tokenExplicitMaxTtlSeconds"`
}

// OpenVaultRoleOwner loads the isolated role-proof signing and metadata reader.
func OpenVaultRoleOwner(path string) (*http.Server, func(), error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted Vault role owner configuration")
	}
	defer clear(raw)
	var cfg vaultRoleOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "Vault role owner configuration"); err != nil {
		return nil, nil, err
	}
	timeout := cfg.Timeout.Value()
	if cfg.Version != 1 || timeout <= 0 || timeout > 3*time.Second {
		return nil, nil, errors.New("Vault role owner requires version 1 and a timeout up to 3s")
	}
	server, err := ownerListener(cfg.Listen, "Vault role owner", timeout)
	if err != nil {
		return nil, nil, err
	}
	seed, err := readMaterial(cfg.SigningKey.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, nil, errors.New("Vault role proof requires 32 raw signing seed bytes in a trusted secret file")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)

	v := cfg.Vault
	roots, err := LoadRoots(v.CAFile)
	if err != nil {
		return nil, nil, errors.New("cannot load Vault role owner upstream CA")
	}
	credential, err := readMaterial(v.ReadTokenFile, 4096, true)
	defer clear(credential)
	if err != nil {
		return nil, nil, errors.New("cannot load Vault role metadata reader credential")
	}
	profile := vaultgrant.Profile{InstallationID: cfg.InstallationID, KVMount: v.KVMount,
		VaultProfileDigest: v.ProfileDigest, VaultAudience: v.Audience, TokenTTL: int64(v.TokenTTL), TokenExplicitMaxTTL: int64(v.TokenExplicitMaxTTL)}
	backend, err := vaultgrant.NewVaultRoleBackend(vaultgrant.VaultRoleBackendConfig{
		Origin: v.Origin, Namespace: v.Namespace, JWTMount: v.JWTMount, Token: string(bytes.TrimSpace(credential)), Roots: roots, Profile: profile,
	})
	if err != nil {
		return nil, nil, err
	}
	handler, err := vaultgrant.NewRoleProofOwner(vaultgrant.RoleProofOwnerConfig{
		Profile: profile, CallerURI: cfg.CallerURI, ExchangeCaller: cfg.ExchangeCaller, ExchangeAudience: cfg.ExchangeAudience,
		Projects: cfg.Projects, Timeout: timeout,
		SigningKey: vaultgrant.SigningKey{Issuer: cfg.SigningKey.Issuer, KeyID: cfg.SigningKey.KeyID, Key: key},
	}, backend)
	if err != nil {
		backend.Close()
		return nil, nil, err
	}
	server.Handler = handler
	return server, backend.Close, nil
}
