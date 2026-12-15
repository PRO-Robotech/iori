// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

// VaultProjectionAuthorityConfig supplies the dedicated projector listener and
// its independently installed current IAM reader.
type VaultProjectionAuthorityConfig struct {
	Listener *http.Server
	Handler  vaultgrant.ProjectionAuthorityHandlerConfig
	Subjects vaultgrant.ProjectionSubjectChecker
}

func (c Config) openVaultProjectionAuthority(repository *store.Store, model vaultgrant.ModelReader) (*http.Server, error) {
	cfg, profile := c.VaultProjectionAuthority, c.Vault
	if cfg.Listener == nil || cfg.Listener.Handler != nil || profile.Protected == nil {
		return nil, errors.New("Vault projection authority requires a dedicated listener and protected Vault OAuth")
	}
	authority, err := vaultgrant.NewProjectionAuthority(vaultgrant.ProjectionAuthorityConfig{
		Profile: vaultgrant.Profile{AuthMode: profile.Transport.AuthMode, InstallationID: profile.InstallationID,
			KVMount: profile.Transport.KVMount, VaultProfileDigest: profile.ProfileDigest, VaultAudience: profile.Protected.Admission.Audience},
		ClientBindings: profile.Protected.ClientBindings, ModelRevision: c.Registration.ModelRevision, ModelDigest: c.Registration.ModelDigest,
		PendingIntents: repository, Published: repository, ProjectInventory: repository,
	}, repository, model, cfg.Subjects)
	if err != nil {
		return nil, fmt.Errorf("configure Vault projection authority: %w", err)
	}
	handlerConfig := cfg.Handler
	handlerConfig.WorkloadVaultNamespace = profile.Transport.Namespace
	handler, err := vaultgrant.NewProjectionAuthorityHandler(authority, handlerConfig)
	if err != nil {
		return nil, fmt.Errorf("configure Vault projection authority listener: %w", err)
	}
	cfg.Listener.Handler = handler
	return cfg.Listener, nil
}
