// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const maxOpenBaoTokenTTLSeconds = 60

const (
	OpenBaoWorkloadMount = "iori-workload"
	openBaoWorkloadClaim = "kaname_sa_key_id"
)

// OpenBaoJWTProfile pins a one-shot JWT role and the native mount used by
// guarded inline authentication.
type OpenBaoJWTProfile struct {
	AuthMount           string                     `json:"authMount"`
	MountAccessor       string                     `json:"mountAccessor"`
	NamespaceID         string                     `json:"namespaceId"`
	Role                string                     `json:"role"`
	Issuer              string                     `json:"issuer"`
	JWKSURL             string                     `json:"jwksUrl"`
	JWKSCAPEM           string                     `json:"jwksCaPem,omitempty"`
	JWKSCAPEMFile       string                     `json:"jwksCaFile,omitempty"`
	JWKSCAPEMSHA256     string                     `json:"jwksCaSha256,omitempty"`
	RevisionDigest      string                     `json:"revisionDigest"`
	Audiences           []string                   `json:"audiences"`
	SupportedAlgorithms []string                   `json:"supportedAlgorithms"`
	TokenTTLSeconds     int                        `json:"tokenTtlSeconds"`
	Local               bool                       `json:"local"`
	HumanTokenPolicies  *OpenBaoHumanTokenPolicies `json:"humanTokenPolicies,omitempty"`
}

// OpenBaoHumanTokenPolicies selects the native subject template for one
// installation and its own Kaname Vault OAuth client.
type OpenBaoHumanTokenPolicies struct {
	InstallationID string `json:"installationId"`
	ClientID       string `json:"clientId"`
}

func openBaoHumanPolicyPrefix(installationID string) string {
	return fmt.Sprintf("iori-human-v1-%x-", sha256.Sum256([]byte(installationID)))
}

// OpenBaoHumanPolicyName identifies the single native policy slot for a
// canonical Kaname user in an installation.
func OpenBaoHumanPolicyName(installationID, subject string) string {
	sub, human := strings.CutPrefix(subject, "user:")
	if !jwsv1.ValidID(installationID) || !human || !ids.IsValid(sub, "usr") {
		return ""
	}
	return openBaoHumanPolicyPrefix(installationID) + sub
}

// AllowsAudience reports whether the exact audience is installed for this role.
func (p OpenBaoJWTProfile) AllowsAudience(value string) bool {
	return value != "" && slices.Contains(p.Audiences, value)
}

func (p OpenBaoJWTProfile) valid(namespace string) bool {
	if !vaultkv.ValidOpenBaoJWTLogin(p.AuthMount, p.Role) ||
		!jwsv1.ValidID(p.MountAccessor) || !jwsv1.ValidID(p.NamespaceID) || (namespace == "") != (p.NamespaceID == "root") ||
		!vaultMetadataHTTPS(p.Issuer) || !vaultMetadataHTTPS(p.JWKSURL) ||
		p.JWKSCAPEMFile != "" || p.JWKSCAPEMSHA256 != "" ||
		!x509.NewCertPool().AppendCertsFromPEM([]byte(p.JWKSCAPEM)) ||
		len(p.Audiences) == 0 || len(p.SupportedAlgorithms) == 0 || !validJWTSigningAlgorithms(p.SupportedAlgorithms) ||
		p.TokenTTLSeconds <= 0 || p.TokenTTLSeconds > maxOpenBaoTokenTTLSeconds {
		return false
	}
	if human := p.HumanTokenPolicies; human != nil &&
		(!jwsv1.ValidID(human.InstallationID) || !jwsv1.ValidID(human.ClientID) ||
			p.AuthMount == OpenBaoWorkloadMount || p.Local || len(p.Audiences) != 1) {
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

func validOpenBaoWorkloadProfile(namespace string, user, workload *OpenBaoJWTProfile) bool {
	return user != nil && workload.valid(namespace) && workload.AuthMount == OpenBaoWorkloadMount &&
		user.AuthMount != OpenBaoWorkloadMount && workload.Role == "kaname" && !workload.Local &&
		user.MountAccessor != workload.MountAccessor && user.NamespaceID == workload.NamespaceID &&
		user.Issuer == workload.Issuer && user.JWKSURL == workload.JWKSURL && user.JWKSCAPEM == workload.JWKSCAPEM &&
		slices.Equal(sortedCopy(user.SupportedAlgorithms), sortedCopy(workload.SupportedAlgorithms)) &&
		len(workload.Audiences) == 1 && !user.AllowsAudience(workload.Audiences[0])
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
	BoundClaimsType       string                     `json:"bound_claims_type"`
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

// VerifyWorkloadProfile opens only the exact role and issuer readback. A native
// workload policy does not require creating an Identity entity or alias first.
func (c *VaultMetadataClient) VerifyWorkloadProfile(ctx context.Context) error {
	if c == nil || c.openBaoWorkload == nil {
		return errVaultMetadataConfig
	}
	return c.verifyOpenBaoProfile(ctx, c.openBaoWorkload, true)
}

func (c *VaultMetadataClient) verifyOpenBaoProfile(ctx context.Context, p *OpenBaoJWTProfile, workload bool) error {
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
	if !found || role.RoleType != "jwt" || role.UserClaimPointer == nil || *role.UserClaimPointer ||
		!slices.Equal(sortedCopy(role.BoundAudiences), p.Audiences) || role.BoundSubject != "" ||
		role.GroupsClaim == nil || *role.GroupsClaim != "" || len(role.ClaimMappings) != 0 || len(role.OAuthMetadata) != 0 ||
		role.TokenPolicies == nil || role.TemplateTokenPolicies == nil ||
		*role.TemplateTokenPolicies != (workload || p.HumanTokenPolicies != nil) ||
		!role.NoDefaultPolicy || role.TokenType != "service" || role.TokenTTL != p.TokenTTLSeconds ||
		role.TokenExplicitMaxTTL != p.TokenTTLSeconds || role.TokenMaxTTL == nil ||
		(*role.TokenMaxTTL != 0 && *role.TokenMaxTTL != p.TokenTTLSeconds) || role.TokenPeriod == nil || *role.TokenPeriod != 0 ||
		role.ClockSkewLeeway != -1 || role.ExpirationLeeway != -1 || role.NotBeforeLeeway != -1 || role.VerboseOIDCLogging {
		return errVaultMetadataDrift
	}
	if workload {
		if role.UserClaim != openBaoWorkloadClaim || role.BoundClaimsType != "string" || len(role.BoundClaims) != 1 ||
			!openBaoBoundClaim(role.BoundClaims, "kaname_principal_type", "service_account") ||
			!slices.Equal(role.TokenPolicies, []string{workloadPolicyPrefix + "{{." + openBaoWorkloadClaim + "}}"}) {
			return errVaultMetadataDrift
		}
	} else if human := p.HumanTokenPolicies; human != nil {
		if role.UserClaim != "sub" || role.BoundClaimsType != "string" || len(role.BoundClaims) != 2 ||
			!openBaoBoundClaim(role.BoundClaims, "kaname_principal_type", "user") ||
			!openBaoBoundClaim(role.BoundClaims, "client_id", human.ClientID) ||
			!slices.Equal(role.TokenPolicies, []string{openBaoHumanPolicyPrefix(human.InstallationID) + "{{.sub}}"}) {
			return errVaultMetadataDrift
		}
	} else if role.UserClaim != "sub" || len(role.BoundClaims) != 0 || len(role.TokenPolicies) != 0 {
		return errVaultMetadataDrift
	}
	return nil
}

func openBaoBoundClaim(claims map[string]json.RawMessage, key, expected string) bool {
	var value string
	return json.Unmarshal(claims[key], &value) == nil && value == expected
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

func (p *OpenBaoJWTProfile) matchesAlias(alias openBaoAliasData, entityID, externalID string) bool {
	return alias.Name == externalID && alias.CanonicalID == entityID && alias.MountAccessor == p.MountAccessor &&
		alias.MountPath == "auth/"+p.AuthMount+"/" && alias.MountType == "jwt" && alias.Local != nil && *alias.Local == p.Local
}

func (c *VaultMetadataClient) verifyOpenBaoAlias(ctx context.Context, entity vaultEntityData, externalID string) error {
	p := c.openBao
	var listed, alias openBaoAliasData
	if _, ok := vaultMetadataObject(entity.Aliases[0]); !ok || json.Unmarshal(entity.Aliases[0], &listed) != nil ||
		!vaultMetadataUUID.MatchString(listed.ID) || !p.matchesAlias(listed, entity.ID, externalID) ||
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
	if !found || alias.ID != listed.ID || alias.NamespaceID != p.NamespaceID || !p.matchesAlias(alias, entity.ID, externalID) {
		return errVaultMetadataDrift
	}
	return nil
}
