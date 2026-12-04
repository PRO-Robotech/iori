// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"crypto/x509"
	"errors"
	"fmt"
	"reflect"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// VaultConfig pins the user-delegation profile and its HTTPS data transport.
type VaultConfig struct {
	Transport                  vaultkv.Config
	InstallationID             string
	ProfileDigest              string
	TokenTTLSeconds            int64
	TokenExplicitMaxTTLSeconds int64
	Caller                     string
	ExchangeAudience           string
	MetadataKey                vaultgrant.SigningKey
	RoleKey                    vaultgrant.RoleKey
	Grant                      vaultgrant.GrantVerifierConfig
}

// VaultAuthorities are the external owners of the exact registration fact,
// role read-back and original-actor exchange.
type VaultAuthorities struct {
	Model    vaultgrant.ModelReader
	Roles    vaultgrant.RoleReader
	Exchange vaultgrant.Exchanger
}

func checkVaultConfig(cfg Config, owners VaultAuthorities) error {
	if !configuredVaultOwner(owners.Model) || !configuredVaultOwner(owners.Roles) || !configuredVaultOwner(owners.Exchange) {
		return errors.New("API requires Vault model, role read-back and exchange authorities")
	}
	vault := cfg.Vault
	if vault.Transport.RootCAs == nil || vault.Transport.RootCAs.Equal(x509.NewCertPool()) ||
		vault.Transport.Timeout <= 0 || vault.Transport.Timeout > vaultkv.MaxOperationTime {
		return errors.New("API requires explicit HTTPS trust and a timeout of at most 3s for Vault")
	}
	if err := vault.Transport.Endpoint.Validate(); err != nil {
		return fmt.Errorf("configure Vault endpoint: %w", err)
	}
	if cfg.ReferenceOwners != nil && vault.InstallationID != cfg.ReferenceOwners.InstallationID {
		return errors.New("Vault and reference metadata require the same installation")
	}
	if vault.Grant.Issuer == cfg.PublicKaname.Issuer || vault.ExchangeAudience == cfg.PublicKaname.Audience ||
		vault.ExchangeAudience == cfg.PrivateKaname.Audience || vault.Grant.Audience == cfg.PublicKaname.Audience ||
		vault.Grant.Audience == cfg.PrivateKaname.Audience || vault.Grant.Audience == vault.ExchangeAudience {
		return errors.New("Vault delegation requires a dedicated grant issuer and dedicated exchange and grant audiences")
	}
	return nil
}

func configuredVaultOwner(owner any) bool {
	value := reflect.ValueOf(owner)
	switch value.Kind() {
	case reflect.Invalid:
		return false
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return !value.IsNil()
	default:
		return true
	}
}

func (c VaultConfig) open(registration RegistrationPolicy, owners VaultAuthorities,
	public *access.Kaname, repository *store.Store,
) (*vaultkv.Client, error) {
	grants, err := vaultgrant.NewGrantVerifier(c.Grant)
	if err != nil {
		return nil, fmt.Errorf("configure Vault grant verifier: %w", err)
	}
	issuer, err := vaultgrant.NewIssuer(vaultgrant.IssuerConfig{
		Profile: vaultgrant.Profile{
			InstallationID: c.InstallationID, KVMount: c.Transport.KVMount, VaultProfileDigest: c.ProfileDigest,
			VaultAudience: c.Grant.Audience, TokenTTL: c.TokenTTLSeconds, TokenExplicitMaxTTL: c.TokenExplicitMaxTTLSeconds,
		},
		Endpoint: c.Transport.Endpoint, Caller: c.Caller, Audience: c.ExchangeAudience,
		ModelRevision: registration.ModelRevision, ModelDigest: registration.ModelDigest,
		MetadataKey: c.MetadataKey, RoleKey: c.RoleKey,
	}, public, repository, owners.Model, owners.Roles, owners.Exchange, grants)
	if err != nil {
		return nil, fmt.Errorf("configure Vault grant issuer: %w", err)
	}
	return vaultkv.New(c.Transport, issuer)
}
