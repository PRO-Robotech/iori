// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

// InstalledAuthorities are the externally supplied registration and Vault
// grant authorities.
type InstalledAuthorities struct {
	// KanameRegistration supplies all registration reads via the shared adapter.
	// Configure it without the direct readers or Vault.Model.
	KanameRegistration kanameregistry.Reader
	Registration       service.Registration
	Reservations       service.ReservationAuthority
	RegistrationFacts  service.RegistrationReader
	VaultRegistration  service.VaultRegistrationReader
	Vault              VaultKanameAuthorities
}

type VaultKanameAuthorities struct {
	Model    vaultgrant.ModelReader
	Exchange access.VaultExchangeTransport
}

// OpenRuntime assembles the installation without accepting traffic. Call close
// after Run returns to retire the listeners' dependencies and idle transports.
func OpenRuntime(ctx context.Context, path string, owners InstalledAuthorities) (*apiruntime.Runtime, func() error, error) {
	config, err := Load(path)
	if err != nil {
		return nil, nil, err
	}
	loaded, err := config.LoadRuntime()
	if err != nil {
		return nil, nil, err
	}
	wal, err := config.LoadWAL()
	if err != nil {
		return nil, nil, fmt.Errorf("configure WAL authority: %w", err)
	}
	evidence, planner, err := config.LoadEffectAuthorities()
	if err != nil {
		return nil, nil, fmt.Errorf("configure effect evidence: %w", err)
	}
	loaded.ReferenceOwners, err = config.loadReferenceOwners()
	if err != nil {
		return nil, nil, err
	}
	loaded.Vault, err = config.LoadVaultRuntime()
	if err != nil {
		return nil, nil, fmt.Errorf("configure Vault profile: %w", err)
	}
	defer clear(loaded.Vault.MetadataKey.Key)
	roleOwner, err := config.loadVaultRoleOwner()
	if err != nil {
		return nil, nil, fmt.Errorf("configure Vault role owner: %w", err)
	}
	manifests, err := config.LoadRegistry()
	if err != nil {
		return nil, nil, fmt.Errorf("configure manifest authority: %w", err)
	}
	runtime, err := apiruntime.New(ctx, loaded, apiruntime.Authorities{
		WAL: wal, Manifests: manifests, StatusEvidence: evidence,
		KanameRegistration: owners.KanameRegistration,
		Registration:       owners.Registration, Reservations: owners.Reservations,
		RegistrationFacts: owners.RegistrationFacts, VaultRegistration: owners.VaultRegistration,
		Assignments: planner, Vault: apiruntime.VaultAuthorities{Model: owners.Vault.Model, Roles: roleOwner, Exchange: owners.Vault.Exchange},
	})
	if err != nil {
		manifests.Close()
		return nil, nil, err
	}
	return runtime, func() error {
		defer manifests.Close()
		return runtime.Close()
	}, nil
}
