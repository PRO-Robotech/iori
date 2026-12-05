// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"crypto/x509"
	"errors"
	"fmt"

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
// Vault authorization read-back and original-actor exchange.
type VaultAuthorities struct {
	Model    vaultgrant.ModelReader
	Roles    vaultgrant.RoleReader
	Exchange access.VaultExchangeTransport
}

// ValidateCredentialFlow ensures the transport and verifier agree on the
// credential format and only the login profile configures a Vault token TTL.
func (c VaultConfig) ValidateCredentialFlow() error {
	if err := c.Transport.Endpoint.Validate(); err != nil {
		return fmt.Errorf("configure Vault endpoint: %w", err)
	}
	if c.Transport.AuthMode != c.Grant.AuthMode {
		return errors.New("Vault endpoint and grant verifier require the same auth mode")
	}
	if c.Transport.AuthMode == vaultkv.AuthKanameJWT {
		if c.TokenTTLSeconds != 0 || c.TokenExplicitMaxTTLSeconds != 0 {
			return errors.New("direct Kaname JWT access requires zero Vault token TTLs")
		}
	} else if c.TokenTTLSeconds <= 0 || c.TokenTTLSeconds > c.TokenExplicitMaxTTLSeconds ||
		c.TokenExplicitMaxTTLSeconds > vaultkv.MaxTokenTTLSeconds {
		return errors.New("Vault login requires positive Vault token TTLs within the permitted maximum")
	}
	return nil
}

func checkVaultConfig(cfg Config, owners VaultAuthorities, hasNativeRegistration bool) error {
	if (!hasNativeRegistration && !configuredAuthority(owners.Model)) || !configuredAuthority(owners.Roles) || !configuredAuthority(owners.Exchange) {
		return errors.New("API requires Vault model, authorization read-back and exchange authorities")
	}
	vault := cfg.Vault
	if vault.Transport.RootCAs == nil || vault.Transport.RootCAs.Equal(x509.NewCertPool()) ||
		vault.Transport.Timeout <= 0 || vault.Transport.Timeout > vaultkv.MaxOperationTime {
		return errors.New("API requires explicit HTTPS trust and a timeout of at most 3s for Vault")
	}
	if err := vault.ValidateCredentialFlow(); err != nil {
		return err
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

func (c VaultConfig) open(registration RegistrationPolicy, owners VaultAuthorities,
	public *access.Kaname, repository *store.Store,
) (*vaultkv.Client, error) {
	grants, err := vaultgrant.NewGrantVerifier(c.Grant)
	if err != nil {
		return nil, fmt.Errorf("configure Vault grant verifier: %w", err)
	}
	issuer, err := vaultgrant.NewIssuer(vaultgrant.IssuerConfig{
		Profile: vaultgrant.Profile{
			AuthMode:       c.Transport.AuthMode,
			InstallationID: c.InstallationID, KVMount: c.Transport.KVMount, VaultProfileDigest: c.ProfileDigest,
			VaultAudience: c.Grant.Audience, TokenTTL: c.TokenTTLSeconds, TokenExplicitMaxTTL: c.TokenExplicitMaxTTLSeconds,
		},
		Endpoint: c.Transport.Endpoint, Caller: c.Caller, Audience: c.ExchangeAudience,
		ModelRevision: registration.ModelRevision, ModelDigest: registration.ModelDigest,
		MetadataKey: c.MetadataKey, RoleKey: c.RoleKey,
	}, public, repository, owners.Model, owners.Roles, grants)
	if err != nil {
		return nil, fmt.Errorf("configure Vault grant issuer: %w", err)
	}
	return vaultkv.New(c.Transport, issuer)
}
