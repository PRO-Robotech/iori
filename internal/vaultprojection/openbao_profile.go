// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"slices"
	"strings"
	"unicode"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const maxOpenBaoTokenTTLSeconds = 60

// OpenBaoJWTProfile pins a one-shot JWT role and the native mount used by
// guarded inline authentication. Effective policies come from provisioned
// identities and the verified ACL projection.
type OpenBaoJWTProfile struct {
	AuthMount           string   `json:"authMount"`
	MountAccessor       string   `json:"mountAccessor"`
	NamespaceID         string   `json:"namespaceId"`
	Role                string   `json:"role"`
	Issuer              string   `json:"issuer"`
	JWKSURL             string   `json:"jwksUrl"`
	JWKSCAPEM           string   `json:"jwksCaPem"`
	RevisionDigest      string   `json:"revisionDigest"`
	Audiences           []string `json:"audiences"`
	SupportedAlgorithms []string `json:"supportedAlgorithms"`
	TokenTTLSeconds     int      `json:"tokenTtlSeconds"`
	Local               bool     `json:"local"`
}

// AllowsAudience reports whether the exact audience is installed for this role.
func (p OpenBaoJWTProfile) AllowsAudience(value string) bool {
	return value != "" && slices.Contains(p.Audiences, value)
}

func (p OpenBaoJWTProfile) valid(namespace string) bool {
	if !vaultkv.ValidOpenBaoJWTLogin(p.AuthMount, p.Role) ||
		!jwsv1.ValidID(p.MountAccessor) || !jwsv1.ValidID(p.NamespaceID) || (namespace == "") != (p.NamespaceID == "root") ||
		!vaultMetadataHTTPS(p.Issuer) || !vaultMetadataHTTPS(p.JWKSURL) ||
		!x509.NewCertPool().AppendCertsFromPEM([]byte(p.JWKSCAPEM)) ||
		len(p.Audiences) == 0 || len(p.SupportedAlgorithms) == 0 || !validJWTSigningAlgorithms(p.SupportedAlgorithms) ||
		p.TokenTTLSeconds <= 0 || p.TokenTTLSeconds > maxOpenBaoTokenTTLSeconds {
		return false
	}
	audiences := sortedCopy(p.Audiences)
	for index, audience := range audiences {
		if audience == "" || strings.ContainsFunc(audience, unicode.IsSpace) || (index > 0 && audience == audiences[index-1]) {
			return false
		}
	}
	return true
}

func sortedCopy(values []string) []string {
	result := slices.Clone(values)
	slices.Sort(result)
	return result
}

type openBaoAuthMountData struct {
	Accessor string `json:"accessor"`
	Type     string `json:"type"`
	Local    *bool  `json:"local"`
	Config   struct {
		CaseSensitiveAlias  bool     `json:"case_sensitive_alias"`
		TokenType           string   `json:"token_type"`
		NonHMACRequestKeys  []string `json:"audit_non_hmac_request_keys"`
		NonHMACResponseKeys []string `json:"audit_non_hmac_response_keys"`
	} `json:"config"`
}

type openBaoJWTConfigData struct {
	BoundIssuer         string                     `json:"bound_issuer"`
	JWKSURL             string                     `json:"jwks_url"`
	JWKSCAPEM           string                     `json:"jwks_ca_pem"`
	SupportedAlgorithms []string                   `json:"jwt_supported_algs"`
	StaticKeys          []string                   `json:"jwt_validation_pubkeys"`
	JWKSPairs           []json.RawMessage          `json:"jwks_pairs"`
	OIDCDiscoveryURL    string                     `json:"oidc_discovery_url"`
	OIDCDiscoveryCAPEM  string                     `json:"oidc_discovery_ca_pem"`
	OIDCClientID        string                     `json:"oidc_client_id"`
	ProviderConfig      map[string]json.RawMessage `json:"provider_config"`
	OverrideServerNames []string                   `json:"override_allowed_server_names"`
	DefaultRole         *string                    `json:"default_role"`
}

type openBaoJWTRoleData struct {
	RoleType              string                     `json:"role_type"`
	UserClaim             string                     `json:"user_claim"`
	UserClaimPointer      *bool                      `json:"user_claim_json_pointer"`
	BoundAudiences        []string                   `json:"bound_audiences"`
	BoundSubject          string                     `json:"bound_subject"`
	BoundClaims           map[string]json.RawMessage `json:"bound_claims"`
	GroupsClaim           *string                    `json:"groups_claim"`
	ClaimMappings         map[string]string          `json:"claim_mappings"`
	OAuthMetadata         []string                   `json:"oauth2_metadata"`
	TokenPolicies         []string                   `json:"token_policies"`
	TemplateTokenPolicies *bool                      `json:"token_policies_template_claims"`
	NoDefaultPolicy       bool                       `json:"token_no_default_policy"`
	TokenType             string                     `json:"token_type"`
	TokenTTL              int                        `json:"token_ttl"`
	TokenExplicitMaxTTL   int                        `json:"token_explicit_max_ttl"`
	TokenMaxTTL           *int                       `json:"token_max_ttl"`
	TokenPeriod           *int                       `json:"token_period"`
	ClockSkewLeeway       int                        `json:"clock_skew_leeway"`
	ExpirationLeeway      int                        `json:"expiration_leeway"`
	NotBeforeLeeway       int                        `json:"not_before_leeway"`
	VerboseOIDCLogging    bool                       `json:"verbose_oidc_logging"`
}

func (c *VaultMetadataClient) verifyOpenBaoProfile(ctx context.Context) error {
	p := c.openBao
	var mount openBaoAuthMountData
	found, err := c.readData(ctx, "/v1/sys/mounts/auth/"+p.AuthMount, vaultProfileRead, &mount)
	if err != nil {
		return err
	}
	if !found || mount.Type != "jwt" || mount.Accessor != p.MountAccessor || mount.Local == nil || *mount.Local != p.Local ||
		!mount.Config.CaseSensitiveAlias || (mount.Config.TokenType != "default-service" && mount.Config.TokenType != "service") ||
		len(mount.Config.NonHMACRequestKeys) != 0 || len(mount.Config.NonHMACResponseKeys) != 0 {
		return errVaultMetadataDrift
	}

	authPath := "/v1/auth/" + p.AuthMount
	var config openBaoJWTConfigData
	found, err = c.readData(ctx, authPath+"/config", vaultProfileRead, &config)
	if err != nil {
		return err
	}
	if !found || config.BoundIssuer != p.Issuer || config.JWKSURL != p.JWKSURL || config.JWKSCAPEM != p.JWKSCAPEM ||
		!slices.Equal(sortedCopy(config.SupportedAlgorithms), p.SupportedAlgorithms) ||
		len(config.StaticKeys) != 0 || len(config.JWKSPairs) != 0 || len(config.ProviderConfig) != 0 ||
		config.OIDCDiscoveryURL != "" || config.OIDCDiscoveryCAPEM != "" || config.OIDCClientID != "" ||
		len(config.OverrideServerNames) != 0 || config.DefaultRole == nil || *config.DefaultRole != "" {
		return errVaultMetadataDrift
	}

	var role openBaoJWTRoleData
	found, err = c.readData(ctx, authPath+"/role/"+p.Role, vaultProfileRead, &role)
	if err != nil {
		return err
	}
	if !found || role.RoleType != "jwt" || role.UserClaim != "sub" || role.UserClaimPointer == nil || *role.UserClaimPointer ||
		!slices.Equal(sortedCopy(role.BoundAudiences), p.Audiences) || role.BoundSubject != "" || len(role.BoundClaims) != 0 ||
		role.GroupsClaim == nil || *role.GroupsClaim != "" || len(role.ClaimMappings) != 0 || len(role.OAuthMetadata) != 0 ||
		role.TokenPolicies == nil || len(role.TokenPolicies) != 0 || role.TemplateTokenPolicies == nil || *role.TemplateTokenPolicies ||
		!role.NoDefaultPolicy || role.TokenType != "service" || role.TokenTTL != p.TokenTTLSeconds ||
		role.TokenExplicitMaxTTL != p.TokenTTLSeconds || role.TokenMaxTTL == nil ||
		(*role.TokenMaxTTL != 0 && *role.TokenMaxTTL != p.TokenTTLSeconds) || role.TokenPeriod == nil || *role.TokenPeriod != 0 ||
		role.ClockSkewLeeway != -1 || role.ExpirationLeeway != -1 || role.NotBeforeLeeway != -1 || role.VerboseOIDCLogging {
		return errVaultMetadataDrift
	}
	return nil
}

type openBaoAliasData struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	CanonicalID   string `json:"canonical_id"`
	NamespaceID   string `json:"namespace_id"`
	MountAccessor string `json:"mount_accessor"`
	MountPath     string `json:"mount_path"`
	MountType     string `json:"mount_type"`
	Local         *bool  `json:"local"`
}

func (c *VaultMetadataClient) verifyOpenBaoAlias(ctx context.Context, entity vaultEntityData, externalID string) error {
	p := c.openBao
	matches := func(alias openBaoAliasData) bool {
		return alias.Name == externalID && alias.CanonicalID == entity.ID && alias.MountAccessor == p.MountAccessor &&
			alias.MountPath == "auth/"+p.AuthMount+"/" && alias.MountType == "jwt" && alias.Local != nil && *alias.Local == p.Local
	}
	var listed, alias openBaoAliasData
	if _, ok := vaultMetadataObject(entity.Aliases[0]); !ok || json.Unmarshal(entity.Aliases[0], &listed) != nil ||
		!vaultMetadataUUID.MatchString(listed.ID) || !matches(listed) ||
		(listed.NamespaceID != "" && listed.NamespaceID != p.NamespaceID) {
		return errVaultMetadataDrift
	}
	if expected := c.subjectAliasIDs[externalID]; expected != "" && listed.ID != expected {
		return errVaultMetadataDrift
	}
	found, err := c.readData(ctx, "/v1/identity/entity-alias/id/"+listed.ID, vaultMetadataAccess, &alias)
	if err != nil {
		return err
	}
	if !found || alias.ID != listed.ID || alias.NamespaceID != p.NamespaceID || !matches(alias) {
		return errVaultMetadataDrift
	}
	return nil
}
