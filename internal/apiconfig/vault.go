// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const maxVaultGrantKeyBytes = 16 << 10

type VaultConfig struct {
	Origin                     string           `json:"origin"`
	Namespace                  string           `json:"namespace"`
	AuthMode                   vaultkv.AuthMode `json:"authMode"`
	JWTMount                   string           `json:"jwtMount"`
	KVMount                    string           `json:"kvMount"`
	CAFile                     string           `json:"caFile"`
	Timeout                    Duration         `json:"timeout"`
	ProfileDigest              string           `json:"profileDigest"`
	TokenTTLSeconds            int              `json:"tokenTtlSeconds"`
	TokenExplicitMaxTTLSeconds int              `json:"tokenExplicitMaxTtlSeconds"`
	Caller                     string           `json:"caller"`
	ExchangeAudience           string           `json:"exchangeAudience"`
	MetadataKey                VaultMetadataKey `json:"metadataKey"`
	RoleKey                    VaultRoleKey     `json:"roleKey"`
	RoleOwner                  ReferenceOwner   `json:"roleOwner"`
	Grant                      VaultGrantKey    `json:"grant"`
	Protected                  *ProtectedVault  `json:"protected,omitempty"`
}

// ProtectedVault configures the Vault-audience Kaname admission and external
// route for ordinary OAuth credentials.
type ProtectedVault struct {
	Kaname                KanameAdmission        `json:"kaname"`
	Route                 ReferenceOwner         `json:"route"`
	ProofAudience         string                 `json:"proofAudience"`
	ProjectionAudience    string                 `json:"projectionAudience"`
	ClientBindings        map[string]string      `json:"clientBindings"`
	CLIClientBindingFiles *CLIClientBindingFiles `json:"cliClientBindingFiles,omitempty"`
	BodyKeyID             string                 `json:"bodyKeyId"`
	BodyKeyFile           string                 `json:"bodyKeyFile"`
}

type VaultMetadataKey struct {
	Issuer   string `json:"issuer"`
	KeyID    string `json:"keyId"`
	SeedFile string `json:"seedFile"`
}

type VaultRoleKey struct {
	Issuer    string `json:"issuer"`
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"`
}

type VaultGrantKey struct {
	Issuer        string `json:"issuer"`
	Audience      string `json:"audience"`
	KeyID         string `json:"keyId"`
	PublicKeyFile string `json:"publicKeyFile"`
}

// LoadVaultRuntime reads the protected deployment profile and its pinned Vault
// credentials. The runtime binds it to this installation's live authorities.
func (c Config) LoadVaultRuntime() (apiruntime.VaultConfig, error) {
	v := c.Platform.Vault
	if !exactHTTPSOrigin(v.Origin) {
		return apiruntime.VaultConfig{}, errors.New("Vault profile requires an exact HTTPS origin")
	}
	loaded := apiruntime.VaultConfig{
		Transport: vaultkv.Config{Endpoint: vaultkv.Endpoint{
			Origin: v.Origin, Namespace: v.Namespace, AuthMode: v.AuthMode, JWTMount: v.JWTMount, KVMount: v.KVMount,
		}},
		InstallationID: c.InstallationID, ProfileDigest: v.ProfileDigest, Caller: v.Caller, ExchangeAudience: v.ExchangeAudience,
		TokenTTLSeconds: int64(v.TokenTTLSeconds), TokenExplicitMaxTTLSeconds: int64(v.TokenExplicitMaxTTLSeconds),
	}
	if v.AuthMode == vaultkv.AuthProtectedOAuth {
		if v.Protected == nil || v.Grant != (VaultGrantKey{}) || v.CAFile != "" {
			return apiruntime.VaultConfig{}, errors.New("protected Vault OAuth requires protected settings and a pinned route")
		}
		protected := *v.Protected
		if files := protected.CLIClientBindingFiles; files != nil {
			if c.CLILogin == nil || c.CLILogin.Vault == nil || files.PrimaryClientIDFile != c.Runtime.PublicPortalClientIDFile ||
				files.PrimaryClientIDFile != c.CLILogin.Primary.Kaname.ClientIDFile || files.VaultClientIDFile != c.CLILogin.Vault.Kaname.ClientIDFile {
				return apiruntime.VaultConfig{}, errors.New("protected Vault binding must use the API and CLI enrollment projections")
			}
			var err error
			protected.ClientBindings, err = files.bind(&protected.Kaname, protected.ClientBindings)
			if err != nil {
				return apiruntime.VaultConfig{}, err
			}
		}
		v.Protected = &protected
		loaded.Protected = &apiruntime.ProtectedVaultConfig{
			ProofAudience: v.Protected.ProofAudience, ClientBindings: v.Protected.ClientBindings, BodyKeyID: v.Protected.BodyKeyID,
		}
	} else {
		if v.Protected != nil {
			return apiruntime.VaultConfig{}, errors.New("protected Vault settings require protected OAuth mode")
		}
		loaded.Grant = vaultgrant.GrantVerifierConfig{
			Issuer: v.Grant.Issuer, Audience: v.Grant.Audience, KeyID: v.Grant.KeyID, AuthMode: v.AuthMode,
		}
	}
	if err := loaded.ValidateCredentialFlow(); err != nil {
		return apiruntime.VaultConfig{}, err
	}
	timeout := v.Timeout.Value()
	if timeout == 0 {
		timeout = vaultkv.MaxOperationTime
	}
	if timeout < 0 || timeout > vaultkv.MaxOperationTime {
		return apiruntime.VaultConfig{}, errors.New("Vault timeout must be positive and at most 3s")
	}
	roleKey, err := decodeProofKey(v.RoleKey.PublicKey)
	if err != nil {
		return apiruntime.VaultConfig{}, fmt.Errorf("load Vault role public key: %w", err)
	}
	if loaded.Protected == nil {
		loaded.Transport.RootCAs, err = LoadRoots(v.CAFile)
		if err != nil {
			return apiruntime.VaultConfig{}, fmt.Errorf("load Vault HTTPS trust: %w", err)
		}
		loaded.Grant.PublicKey, err = loadVaultGrantPublicKey(v.Grant.PublicKeyFile)
		if err != nil {
			return apiruntime.VaultConfig{}, err
		}
	}

	seed, err := readMaterial(v.MetadataKey.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return apiruntime.VaultConfig{}, errors.New("Vault metadata seed requires 32 raw bytes in a trusted secret file")
	}
	metadataKey := ed25519.NewKeyFromSeed(seed)
	metadataPublicKey := base64.RawURLEncoding.EncodeToString(metadataKey.Public().(ed25519.PublicKey))
	if c.Runtime.vaultProofKeyReuse(metadataPublicKey, v.RoleKey.PublicKey) {
		clear(metadataKey)
		return apiruntime.VaultConfig{}, errors.New("Vault, registration, assignment and trusted-build proofs require separate Ed25519 keys")
	}

	loaded.Transport.Timeout = timeout
	loaded.MetadataKey = vaultgrant.SigningKey{Issuer: v.MetadataKey.Issuer, KeyID: v.MetadataKey.KeyID, Key: metadataKey}
	loaded.RoleKey = vaultgrant.RoleKey{Issuer: v.RoleKey.Issuer, KeyID: v.RoleKey.KeyID, Key: roleKey}
	if p := loaded.Protected; p != nil {
		p.Admission, err = v.Protected.Kaname.load(c.Runtime.KanameIssuer)
		if err != nil {
			clear(metadataKey)
			return apiruntime.VaultConfig{}, fmt.Errorf("load protected Vault admission: %w", err)
		}
		p.Admission.RequireDirectAudience = true
		p.BodyKey, err = readMaterial(v.Protected.BodyKeyFile, 32, true)
		if err != nil || len(p.BodyKey) != 32 {
			clear(metadataKey)
			clear(p.BodyKey)
			return apiruntime.VaultConfig{}, errors.New("protected Vault body key requires 32 raw bytes in a trusted secret file")
		}
	}
	return loaded, nil
}

func (c Config) loadVaultRoleOwner() (*vaultgrant.RoleOwner, error) {
	v := c.Platform.Vault
	transport, err := v.RoleOwner.load()
	if err != nil {
		return nil, err
	}
	switch v.AuthMode {
	case "":
		return vaultgrant.NewRoleOwner(c.InstallationID, v.Caller, v.ProfileDigest, transport)
	case vaultkv.AuthKanameJWT:
		return vaultgrant.NewProjectionOwner(c.InstallationID, v.Caller, v.ProfileDigest, transport)
	default:
		return nil, errors.New("invalid Vault authentication mode")
	}
}

func (c RuntimeConfig) vaultProofKeyReuse(metadata, role string) bool {
	// Each loader requires the canonical base64url form of its public pin.
	if metadata == role {
		return true
	}
	for _, key := range c.Registration.Keys {
		if key.PublicKey == metadata || key.PublicKey == role {
			return true
		}
	}
	for _, key := range c.AssignmentProof.Keys {
		if key.PublicKey == metadata || key.PublicKey == role {
			return true
		}
	}
	if transition := c.TrustedBuildTransition; transition != nil {
		for _, key := range transition.Proofs.Keys {
			if key.PublicKey == metadata || key.PublicKey == role {
				return true
			}
		}
	}
	return false
}

func loadVaultGrantPublicKey(path string) (*rsa.PublicKey, error) {
	raw, err := readMaterial(path, maxVaultGrantKeyBytes, false)
	if err != nil {
		return nil, errors.New("could not read trusted Vault grant public key file")
	}
	defer clear(raw)
	data := bytes.TrimSpace(raw)
	begin := []byte("-----BEGIN PUBLIC KEY-----")
	block, rest := pem.Decode(data)
	if !bytes.HasPrefix(data, begin) || bytes.Count(data, []byte("-----BEGIN ")) != 1 ||
		block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("Vault grant key requires a single PKIX PUBLIC KEY PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	public, ok := key.(*rsa.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("Vault grant key requires an RSA public key")
	}
	return public, nil
}
