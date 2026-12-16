// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
)

type runtimeReferenceReaders struct {
	service.RouteAuthority
	service.BindingAuthority
}

func TestRuntimeRejectsTypedNilAuthorities(t *testing.T) {
	base := vaultStartupConfig(t)
	base.ReferenceOwners = nil
	base.Database = &pgxpool.Config{}
	base.Controllers = runtimeProfiles{}
	base.PrivateKaname.ServiceAccountClients = map[string]string{"controller-key": "controller"}
	base.Preconditions, base.Cursors, base.VaultKeys, base.Registration, base.AssignmentProof = runtimeKeys(t)
	owners, references, vault := runtimeOwners{}, runtimeReferenceReaders{}, vaultStartupOwner{}
	installed := Authorities{
		WAL: runtimeWAL{}, Registration: owners, Reservations: owners, RegistrationFacts: owners,
		VaultRegistration: &runtimeVault{}, Manifests: owners, Routes: references, Bindings: references,
		Assignments: owners, StatusEvidence: owners, Vault: VaultAuthorities{Model: vault, Roles: vault, Exchange: vault},
	}
	if err := validate(base, installed); err != nil {
		t.Fatalf("validate complete authorities: %v", err)
	}

	var missingProfiles *runtimeProfiles
	var missingWAL *runtimeWAL
	var missingOwner *runtimeOwners
	var missingVaultRegistration *runtimeVault
	var missingReferences *runtimeReferenceReaders
	for _, test := range []struct {
		name   string
		change func(*Config, *Authorities)
		want   string
	}{
		{"controller profiles", func(c *Config, _ *Authorities) { c.Controllers = missingProfiles }, "profiles for controller admission"},
		{"WAL", func(_ *Config, a *Authorities) { a.WAL = missingWAL }, "WAL authority"},
		{"registration", func(_ *Config, a *Authorities) { a.Registration = missingOwner }, "Kaname registration and Project readers"},
		{"reservations", func(_ *Config, a *Authorities) { a.Reservations = missingOwner }, "Kaname registration and Project readers"},
		{"registration facts", func(_ *Config, a *Authorities) { a.RegistrationFacts = missingOwner }, "Kaname registration and Project readers"},
		{"Vault registration", func(_ *Config, a *Authorities) { a.VaultRegistration = missingVaultRegistration }, "Kaname registration and Project readers"},
		{"manifests", func(_ *Config, a *Authorities) { a.Manifests = missingOwner }, "manifest, route and binding readers"},
		{"routes", func(_ *Config, a *Authorities) { a.Routes = missingReferences }, "manifest, route and binding readers"},
		{"bindings", func(_ *Config, a *Authorities) { a.Bindings = missingReferences }, "manifest, route and binding readers"},
		{"assignment planner", func(_ *Config, a *Authorities) { a.Assignments = missingOwner }, "placement and effect evidence authorities"},
		{"status evidence", func(_ *Config, a *Authorities) { a.StatusEvidence = missingOwner }, "placement and effect evidence authorities"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, authorities := base, installed
			test.change(&cfg, &authorities)
			runtime, err := New(t.Context(), cfg, authorities)
			if runtime != nil {
				_ = runtime.Close()
				t.Fatal("constructed runtime without a required authority")
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("startup error = %v, want %q", err, test.want)
			}
		})
	}

	t.Run("configured reference owners", func(t *testing.T) {
		cfg, authorities := base, installed
		cfg.ReferenceOwners = &ReferenceOwners{
			InstallationID: cfg.Vault.InstallationID,
			Routes:         ownerhttp.Config{PeerURI: "spiffe://test/routes"},
			Databases:      ownerhttp.Config{PeerURI: "spiffe://test/databases"},
		}
		authorities.Routes, authorities.Bindings = missingReferences, missingReferences
		if err := validate(cfg, authorities); err != nil {
			t.Fatalf("configured reference owners without direct readers: %v", err)
		}
		authorities.Routes = references
		if err := validate(cfg, authorities); err == nil || !strings.Contains(err.Error(), "one source") {
			t.Fatalf("validation with both configured and direct reference owners = %v", err)
		}
	})

	t.Run("one registration source", func(t *testing.T) {
		authorities := installed
		authorities.KanameRegistration = &runtimeRegistrationReader{}
		if err := validate(base, authorities); err == nil || !strings.Contains(err.Error(), "one source of Kaname registration") {
			t.Fatalf("validation with both native and direct registration owners = %v", err)
		}
		authorities.Registration, authorities.Reservations, authorities.RegistrationFacts = nil, nil, nil
		authorities.VaultRegistration, authorities.Vault.Model = nil, nil
		if err := validate(base, authorities); err != nil {
			t.Fatalf("validate shared native registration owner: %v", err)
		}
		var missing *runtimeRegistrationReader
		authorities.KanameRegistration = missing
		if err := validate(base, authorities); err == nil || !strings.Contains(err.Error(), "usable native Kaname registration") {
			t.Fatalf("validation with absent native registration owner = %v", err)
		}
	})

	t.Run("native-only registration", func(t *testing.T) {
		cfg := base
		cfg.Registration.NativeOnly = true
		cfg.Registration.Proofs = nil
		cfg.Registration.Provisioners = nil
		if err := validate(cfg, installed); err == nil || !strings.Contains(err.Error(), "usable native Kaname registration") {
			t.Fatalf("validation with direct readers instead of native Kaname = %v", err)
		}
		authorities := installed
		authorities.Registration, authorities.Reservations, authorities.RegistrationFacts = nil, nil, nil
		authorities.VaultRegistration, authorities.Vault.Model = nil, nil
		var missing *runtimeRegistrationReader
		authorities.KanameRegistration = missing
		if err := validate(cfg, authorities); err == nil || !strings.Contains(err.Error(), "usable native Kaname registration") {
			t.Fatalf("validation with typed nil native registration reader = %v", err)
		}
		authorities.KanameRegistration = &runtimeRegistrationReader{}
		if err := validate(cfg, authorities); err != nil {
			t.Fatalf("validate native-only registration: %v", err)
		}
		cfg.Registration.Proofs = base.Registration.Proofs
		if err := validate(cfg, authorities); err == nil || !strings.Contains(err.Error(), "signed proof verification") {
			t.Fatalf("validation with signed proof verifier in native-only mode = %v", err)
		}
	})
}
