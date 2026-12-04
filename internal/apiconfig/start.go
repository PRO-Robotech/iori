// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/service"
)

// InstalledAuthorities are the clients supplied by owners beyond the WAL,
// registry and effect-reader directory in the server configuration.
type InstalledAuthorities struct {
	Registration      service.Registration
	Reservations      service.ReservationAuthority
	RegistrationFacts service.RegistrationReader
	VaultRegistration service.VaultRegistrationReader
	Assignments       service.AssignmentPlanAuthority
	Placement         effectreadback.TargetResolver
	Vault             apiruntime.VaultAuthorities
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
	evidence, err := config.LoadStatusEvidence(owners.Placement)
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
	manifests, err := config.LoadRegistry()
	if err != nil {
		return nil, nil, fmt.Errorf("configure manifest authority: %w", err)
	}
	runtime, err := apiruntime.New(ctx, loaded, apiruntime.Authorities{
		WAL: wal, Manifests: manifests, StatusEvidence: evidence,
		Registration: owners.Registration, Reservations: owners.Reservations,
		RegistrationFacts: owners.RegistrationFacts, VaultRegistration: owners.VaultRegistration,
		Assignments: owners.Assignments, Vault: owners.Vault,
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
