// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

const vaultProofMount = "/run/iori/vault-projection-proof/"

type vaultProofController struct {
	installation string
	load         func(vaultprojection.ProofCheck) (vaultprojection.Config, vaultprojection.NativeReader, func(), error)
}

func newVaultProofController(installation string) *vaultProofController {
	sessions := new(vaultprojection.OpenBaoCertificateSessions)
	return &vaultProofController{installation: installation, load: func(check vaultprojection.ProofCheck) (vaultprojection.Config, vaultprojection.NativeReader, func(), error) {
		return loadVaultProofProfile(check, sessions)
	}}
}

// The OpenBao platform controller publishes the public receipt after the
// initial API startup. Resolve the projected generation on demand so its
// absence blocks only a proof, and a subsequent rotation needs no restart.
func loadVaultProofProfile(check vaultprojection.ProofCheck, sessions *vaultprojection.OpenBaoCertificateSessions) (vaultprojection.Config, vaultprojection.NativeReader, func(), error) {
	var empty vaultprojection.Config
	raw, err := readMaterial(vaultProofMount+"config.json", maxConfigSize, false)
	if err != nil {
		return empty, nil, nil, vaultprojection.ErrProjectionUnavailable
	}
	defer clear(raw)
	cfg, err := decodeVaultProofProfile(raw, check.Key)
	if err != nil {
		return empty, nil, nil, err
	}
	if cfg.loadOpenBaoReadback() != nil || cfg.Vault.OpenBaoCertificateAuth.readbackVersion != 2 || len(cfg.Vault.SubjectEntityIDs) != 0 {
		return empty, nil, nil, vaultprojection.ErrProjectionUnavailable
	}
	// On the private queue the API has selected this single SOC for this
	// application. No retired key, caller-provided role or other policy can
	// be read by this client.
	if check.ClientID != "" {
		cfg.Vault.workloadClients = map[string]string{check.Key.SubjectID: check.ClientID}
	}
	native, err := cfg.openNativeWithSessions(sessions)
	if err != nil {
		return empty, nil, nil, vaultprojection.ErrProjectionUnavailable
	}
	return cfg.projectionConfig(), native, native.Close, nil
}

func decodeVaultProofProfile(raw []byte, key vaultprojection.ProjectionKey) (vaultProjectionOwnerConfig, error) {
	var profile struct {
		Version        int                  `json:"version"`
		InstallationID string               `json:"installationId"`
		Timeout        Duration             `json:"timeout"`
		Vault          projectionOwnerVault `json:"vault"`
	}
	if decodeStrictJSON(raw, &profile, "controller Vault proof profile") != nil ||
		profile.Version != 1 || profile.InstallationID != "iori-mvp" || profile.InstallationID != key.InstallationID ||
		profile.Timeout.Value() <= 0 || profile.Timeout.Value() > workloadFactLifetime {
		return vaultProjectionOwnerConfig{}, vaultprojection.ErrProjectionUnavailable
	}
	v := profile.Vault
	auth := v.OpenBaoCertificateAuth
	if v.ProfileDigest != key.ProfileDigest || v.Origin != databaseOpenBaoOrigin || v.Namespace != "" || v.KVMount != "iori-kv" ||
		v.CAFile != vaultProofMount+"openbao-ca.crt" || v.OpenBaoReadbackFile != "/run/iori/openbao-readback/profile.json" ||
		v.OpenBao == nil || v.OpenBao.AuthMount != "iori-kind" || v.OpenBao.Role != "kaname" ||
		v.OpenBao.HumanTokenPolicies == nil || auth == nil || auth.IssuerCAFile == nil ||
		*auth.IssuerCAFile != vaultProofMount+"projection-client.ca.crt" ||
		auth.Metadata.CertificateFile != vaultProofMount+"metadata.crt" || auth.Metadata.KeyFile != vaultProofMount+"metadata.key" ||
		auth.ProfileRead.CertificateFile != vaultProofMount+"profile.crt" || auth.ProfileRead.KeyFile != vaultProofMount+"profile.key" {
		return vaultProjectionOwnerConfig{}, vaultprojection.ErrProjectionUnavailable
	}
	cfg := vaultProjectionOwnerConfig{Version: profile.Version, InstallationID: profile.InstallationID, Timeout: profile.Timeout,
		Vault: v, Proof: &projectionOwnerProof{}}
	return cfg, nil
}

func (c *vaultProofController) observe(ctx context.Context, q vaultProofRequest) (vaultProofResult, error) {
	var empty vaultProofResult
	if ctx.Err() != nil || c.load == nil || !q.valid(c.installation, time.Now()) {
		return empty, vaultprojection.ErrProjectionUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	result := vaultProofResult{RequestSHA256: q.digest()}
	if result.RequestSHA256 == ([32]byte{}) {
		return empty, vaultprojection.ErrProjectionUnavailable
	}
	config, native, closeNative, err := c.load(q.Check)
	if err != nil {
		return empty, vaultprojection.ErrProjectionUnavailable
	}
	defer closeNative()
	result.Verdict, err = vaultprojection.CheckNativeProof(ctx, config, native, q.Check)
	if err != nil || ctx.Err() != nil || !result.matches(q, time.Now()) {
		return empty, vaultprojection.ErrProjectionUnavailable
	}
	return result, nil
}
