// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestDatabaseOrderMetadataReadinessRequiresWALConfirmation(t *testing.T) {
	scope := Scope{InstallationID: "installation", Address: store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
	}}
	foreignScope := scope
	foreignScope.Address.EnvironmentID = "ien-00000000000000002"
	_, _, database := ownerFixture(t, scope, foreignScope)
	config := Config{
		Scope: scope, ClusterID: "database", NamespaceUID: "00000000-0000-4000-8000-000000000001",
		Vault:           vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "database", AuthMode: vaultkv.AuthProtectedOAuth},
		VaultPathPrefix: "database/data/account/staging",
	}
	wal := new(fixtureWAL)
	wal.unavailable.Store(true)
	reader, err := OpenMetadataReader(t.Context(), database, config, wal)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := reader.ConfirmReadiness(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("metadata readiness with unavailable WAL = %v", err)
	}
	wal.unavailable.Store(false)
	if err := reader.ConfirmReadiness(t.Context()); err != nil {
		t.Fatalf("metadata readiness after WAL recovery = %v", err)
	}
}
