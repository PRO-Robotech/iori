// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

var platformKanameCAPattern = regexp.MustCompile(`^-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----[ \t\r\n]*$`)

const (
	platformInstallationID     = "iori-mvp"
	platformLoginOrigin        = "https://openbao.prt-openbao.svc.cluster.local:8200"
	platformLoginIssuer        = "https://kaname.prt-kaname.svc.cluster.local:9096"
	platformLoginJWKS          = "https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json"
	platformLoginHumanMount    = "iori-kind"
	platformLoginWorkloadMount = "iori-workload"
	platformLoginRole          = "kaname"
)

// Keep the JSON fields in lexical order to match Helm's encoding of the
// public ConfigMap dictionaries. The write-only option is omitted there.
type platformJWTConfig struct {
	BoundIssuer         string `json:"bound_issuer"`
	DefaultRole         string `json:"default_role"`
	JWKSCAPEM           string `json:"jwks_ca_pem"`
	JWKSURL             string `json:"jwks_url"`
	SupportedAlgorithms string `json:"jwt_supported_algs"`
	SkipJWKSValidation  bool   `json:"skip_jwks_validation,omitempty"`
}

type platformJWTRole struct {
	BoundAudiences              string            `json:"bound_audiences"`
	BoundClaims                 map[string]string `json:"bound_claims,omitempty"`
	BoundClaimsType             string            `json:"bound_claims_type,omitempty"`
	ClockSkewLeeway             string            `json:"clock_skew_leeway"`
	ExpirationLeeway            string            `json:"expiration_leeway"`
	GroupsClaim                 string            `json:"groups_claim"`
	NotBeforeLeeway             string            `json:"not_before_leeway"`
	RoleType                    string            `json:"role_type"`
	TokenExplicitMaxTTL         string            `json:"token_explicit_max_ttl"`
	TokenMaxTTL                 string            `json:"token_max_ttl"`
	TokenNoDefaultPolicy        bool              `json:"token_no_default_policy"`
	TokenPeriod                 string            `json:"token_period"`
	TokenPolicies               []string          `json:"token_policies,omitempty"`
	TokenPoliciesTemplateClaims bool              `json:"token_policies_template_claims"`
	TokenTTL                    string            `json:"token_ttl"`
	TokenType                   string            `json:"token_type"`
	UserClaim                   string            `json:"user_claim"`
	UserClaimJSONPointer        bool              `json:"user_claim_json_pointer"`
	VerboseOIDCLogging          bool              `json:"verbose_oidc_logging"`
}

type platformJWTMountConfig struct {
	CaseSensitiveAlias bool   `json:"case_sensitive_alias"`
	TokenType          string `json:"token_type"`
}

type platformJWTMount struct {
	Config platformJWTMountConfig `json:"config"`
	Local  bool                   `json:"local"`
	Type   string                 `json:"type"`
}

type platformDeferredJWTPolicy struct {
	Deferred       bool   `json:"deferred"`
	InstallationID string `json:"installationId"`
}

// platformJWTPlan installs the JWT mounts and their trust before Kaname is
// available. The Vault OAuth receipt supplies the human role separately.
func platformJWTPlan(kanameCA string) ([]baoRequest, error) {
	config, err := platformLoginJWTConfig(kanameCA)
	if err != nil {
		return nil, err
	}
	config.SkipJWKSValidation = true
	mount := platformJWTMount{
		Type:   "jwt",
		Config: platformJWTMountConfig{CaseSensitiveAlias: true, TokenType: "service"},
	}
	steps := [...]struct {
		path  string
		value any
	}{
		{"sys/auth/" + platformLoginHumanMount, mount},
		{"sys/auth/" + platformLoginWorkloadMount, mount},
		{"auth/" + platformLoginHumanMount + "/config", config},
		{"auth/" + platformLoginWorkloadMount + "/config", config},
		{"auth/" + platformLoginWorkloadMount + "/role/" + platformLoginRole, platformWorkloadRole()},
	}
	plan := make([]baoRequest, len(steps))
	for i, step := range steps {
		data, err := json.Marshal(step.value)
		if err != nil {
			return nil, fmt.Errorf("encode initial OpenBao JWT request: %w", err)
		}
		plan[i] = baoRequest{Path: step.path, Data: data}
	}
	return plan, nil
}

// platformHumanRole builds the write body after the caller verifies the
// immutable Vault OAuth enrollment receipt.
func platformHumanRole(clientID string) (map[string]any, error) {
	if !kanameauthority.ValidInteractiveOAuthClientID(clientID) {
		return nil, errors.New("invalid enrolled Kaname Vault OAuth client ID")
	}
	role := platformBaseJWTRole()
	role.BoundClaimsType = "string"
	role.BoundClaims = map[string]string{"client_id": clientID, "kaname_principal_type": "user"}
	role.TokenPoliciesTemplateClaims = true
	role.TokenPolicies = []string{fmt.Sprintf("iori-human-v1-%x-{{.sub}}", sha256.Sum256([]byte(platformInstallationID)))}
	body, err := json.Marshal(role)
	if err != nil {
		return nil, fmt.Errorf("encode OpenBao human JWT role: %w", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode OpenBao human JWT role payload: %w", err)
	}
	return payload, nil
}

func platformLoginDigests(kanameCA string) (humanRevision, humanProfile, workloadRevision, workloadProfile string, err error) {
	docs, err := platformLoginDocuments(kanameCA)
	if err != nil {
		return "", "", "", "", err
	}
	humanRevision, humanProfile, workloadRevision, workloadProfile = publicLoginDigests(docs)
	return humanRevision, humanProfile, workloadRevision, workloadProfile, nil
}

func publicLoginDigests(docs map[string]string) (humanRevision, humanProfile, workloadRevision, workloadProfile string) {
	humanRevision, humanProfile = platformLoginMountDigests(platformLoginHumanMount, docs["jwt-config.json"], docs["jwt-role.json"], docs["jwt-human-token-policies.json"])
	workloadRevision, workloadProfile = platformLoginMountDigests(platformLoginWorkloadMount, docs["jwt-config.json"], docs["jwt-workload-role.json"], "")
	return humanRevision, humanProfile, workloadRevision, workloadProfile
}

// The authority and its public profile are built from the same typed settings.
// The write-only OpenBao setup flag must never appear in a public document.
func platformLoginDocuments(kanameCA string) (map[string]string, error) {
	config, err := platformLoginJWTConfig(kanameCA)
	if err != nil {
		return nil, err
	}
	docs := map[string]string{"kaname-ca.crt": kanameCA}
	for name, document := range map[string]any{
		"jwt-config.json":               config,
		"jwt-role.json":                 platformBaseJWTRole(),
		"jwt-workload-role.json":        platformWorkloadRole(),
		"jwt-human-token-policies.json": platformDeferredJWTPolicy{Deferred: true, InstallationID: platformInstallationID},
	} {
		data, err := json.Marshal(document)
		if err != nil {
			return nil, fmt.Errorf("encode public OpenBao JWT profile: %w", err)
		}
		docs[name] = string(data)
	}
	return docs, nil
}

func platformLoginMountDigests(mount, config, role, human string) (revision, profile string) {
	revision = platformLoginHash("iori-openbao-jwt-profile-input-v1", mount, config, role, human)
	profile = platformLoginHash("iori-openbao-profile-v1", platformLoginOrigin, "", mount, platformLoginRole, revision)
	return revision, profile
}

func platformLoginHash(fields ...string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(strings.Join(fields, "\x00"))))
}

func platformLoginJWTConfig(kanameCA string) (platformJWTConfig, error) {
	if !platformKanameCAPattern.MatchString(kanameCA) {
		return platformJWTConfig{}, errors.New("expected one public Kaname serving CA certificate")
	}
	certificate, err := x509.ParseCertificate(decodeKindPKIPEM(kanameCA, "CERTIFICATE"))
	if err != nil || !certificate.BasicConstraintsValid || !certificate.IsCA ||
		(certificate.KeyUsage != 0 && certificate.KeyUsage&x509.KeyUsageCertSign == 0) {
		return platformJWTConfig{}, errors.New("invalid Kaname serving CA certificate")
	}
	return platformJWTConfig{
		BoundIssuer:         platformLoginIssuer,
		JWKSCAPEM:           kanameCA,
		JWKSURL:             platformLoginJWKS,
		SupportedAlgorithms: "ES256",
	}, nil
}

func platformBaseJWTRole() platformJWTRole {
	return platformJWTRole{
		BoundAudiences:       platformLoginOrigin,
		ClockSkewLeeway:      "-1",
		ExpirationLeeway:     "-1",
		NotBeforeLeeway:      "-1",
		RoleType:             "jwt",
		TokenExplicitMaxTTL:  "5s",
		TokenMaxTTL:          "5s",
		TokenNoDefaultPolicy: true,
		TokenPeriod:          "0s",
		TokenTTL:             "5s",
		TokenType:            "service",
		UserClaim:            "sub",
	}
}

func platformWorkloadRole() platformJWTRole {
	role := platformBaseJWTRole()
	role.BoundAudiences = platformLoginOrigin + "/workload"
	role.BoundClaimsType = "string"
	role.BoundClaims = map[string]string{"kaname_principal_type": "service_account"}
	role.TokenPoliciesTemplateClaims = true
	role.TokenPolicies = []string{"iori-workload-v1-{{.kaname_sa_key_id}}"}
	role.UserClaim = "kaname_sa_key_id"
	return role
}
