// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// VaultOAuthProfile describes the installed JWKS trust for direct OAuth JWTs.
// Reading the synthetic mount accessor and the RAR claim requires Vault
// Enterprise 2.2 or later. Provision the issuer without a competing local or
// global profile in the namespace.
type VaultOAuthProfile struct {
	Name                string   `json:"name"`
	ConfigID            string   `json:"configId"`
	NamespaceID         string   `json:"namespaceId"`
	Issuer              string   `json:"issuer"`
	Audience            string   `json:"audience,omitempty"`
	Audiences           []string `json:"audiences,omitempty"`
	JWKSURI             string   `json:"jwksUri"`
	JWKSCAPEM           string   `json:"jwksCaPem,omitempty"`
	SupportedAlgorithms []string `json:"supportedAlgorithms"`
	ClockSkewLeeway     int      `json:"clockSkewLeeway"`
	Local               bool     `json:"local"`
}

func (p VaultOAuthProfile) valid(namespace string) bool {
	allowed := p.pinnedAudiences()
	if !jwsv1.ValidID(p.Name) || !vaultMetadataUUID.MatchString(p.ConfigID) || !jwsv1.ValidID(p.NamespaceID) ||
		(namespace == "") != (p.NamespaceID == "root") || p.ClockSkewLeeway < 0 ||
		!vaultMetadataHTTPS(p.Issuer) || !vaultMetadataHTTPS(p.JWKSURI) || len(p.SupportedAlgorithms) == 0 ||
		len(allowed) == 0 || (p.Audience != "" && len(p.Audiences) != 0) {
		return false
	}
	for i, audience := range allowed {
		if audience == "" || strings.ContainsFunc(audience, unicode.IsSpace) || (i > 0 && audience == allowed[i-1]) {
			return false
		}
	}
	return validJWTSigningAlgorithms(p.SupportedAlgorithms)
}

func validJWTSigningAlgorithms(algorithms []string) bool {
	seenAlgorithms := make(map[string]bool, len(algorithms))
	for _, algorithm := range algorithms {
		switch algorithm {
		case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA":
			if seenAlgorithms[algorithm] {
				return false
			}
			seenAlgorithms[algorithm] = true
		default:
			return false
		}
	}
	return true
}

func (p VaultOAuthProfile) AllowsAudience(value string) bool {
	return value != "" && (value == p.Audience || slices.Contains(p.Audiences, value))
}

func (p VaultOAuthProfile) pinnedAudiences() []string {
	if p.Audience != "" {
		return []string{p.Audience}
	}
	allowed := slices.Clone(p.Audiences)
	slices.Sort(allowed)
	return allowed
}

func vaultMetadataHTTPS(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil &&
		parsed.Opaque == "" && !strings.Contains(value, "#")
}

func (p VaultOAuthProfile) mountAccessor() string {
	return "oauth-resource-server_" + p.NamespaceID + "_" + p.ConfigID
}

type vaultOAuthProfileData struct {
	Name                         string            `json:"profile_name"`
	ConfigID                     string            `json:"config_id"`
	MountAccessor                string            `json:"mount_accessor"`
	Issuer                       string            `json:"issuer_id"`
	Audiences                    []string          `json:"audiences"`
	UseJWKS                      bool              `json:"use_jwks"`
	JWKSURI                      string            `json:"jwks_uri"`
	JWKSCAPEM                    string            `json:"jwks_ca_pem"`
	PublicKeys                   []json.RawMessage `json:"public_keys"`
	Algorithms                   []string          `json:"supported_algorithms"`
	ClockSkewLeeway              *int              `json:"clock_skew_leeway"`
	Enabled                      bool              `json:"enabled"`
	NoDefaultPolicy              bool              `json:"no_default_policy"`
	OptionalAuthorizationDetails bool              `json:"optional_authorization_details"`
	Local                        *bool             `json:"local"`
	JWTType                      string            `json:"jwt_type"`
	UserClaim                    string            `json:"user_claim"`
	UniqueIDClaim                string            `json:"unique_id_claim"`
	ActorClaim                   string            `json:"actor_claim"`
	AuthorizationDetailsClaim    string            `json:"authorization_details_claim"`
}

// VerifyProfile observes the native trust config at its pinned Vault path.
func (c *VaultMetadataClient) VerifyProfile(ctx context.Context) error {
	if c == nil {
		return errVaultMetadataIO
	}
	if c.openBao != nil {
		return c.verifyOpenBaoProfile(ctx, c.openBao, false)
	}
	want := c.profile
	var got vaultOAuthProfileData
	found, err := c.readData(ctx, vaultOAuthProfilePath+want.Name, vaultProfileRead, &got)
	if err != nil {
		return err
	}
	slices.Sort(got.Algorithms)
	slices.Sort(got.Audiences)
	if !found || got.Name != want.Name || got.ConfigID != want.ConfigID || got.MountAccessor != want.mountAccessor() ||
		got.Issuer != want.Issuer || !slices.Equal(got.Audiences, want.pinnedAudiences()) ||
		!got.UseJWKS || got.JWKSURI != want.JWKSURI || got.JWKSCAPEM != want.JWKSCAPEM || len(got.PublicKeys) != 0 ||
		!slices.Equal(got.Algorithms, want.SupportedAlgorithms) || got.ClockSkewLeeway == nil || *got.ClockSkewLeeway != want.ClockSkewLeeway ||
		!got.Enabled || !got.NoDefaultPolicy || !got.OptionalAuthorizationDetails || got.Local == nil || *got.Local != want.Local ||
		got.JWTType != "access_token" || got.UserClaim != "sub" || got.UniqueIDClaim != "jti" ||
		got.ActorClaim != "act.sub" || got.AuthorizationDetailsClaim != "authorization_details" {
		return errVaultMetadataDrift
	}
	return nil
}

// VaultSubject is the ACL membership of the installed identity for the
// verified profile. The caller also verifies the policies and live authorization.
type VaultSubject struct {
	EntityID          string
	EffectivePolicies []string
}

type vaultEntityData struct {
	ID           string            `json:"id"`
	NamespaceID  string            `json:"namespace_id"`
	Disabled     *bool             `json:"disabled"`
	Policies     json.RawMessage   `json:"policies"`
	Aliases      []json.RawMessage `json:"aliases"`
	Groups       []string          `json:"group_ids"`
	DirectGroups []string          `json:"direct_group_ids"`
	Inherited    []string          `json:"inherited_group_ids"`
}

type vaultEntityAliasData struct {
	ID            string `json:"id"`
	CanonicalID   string `json:"canonical_id"`
	NamespaceID   string `json:"namespace_id"`
	MountAccessor string `json:"mount_accessor"`
	Issuer        string `json:"issuer"`
	ExternalID    string `json:"external_id"`
	Local         *bool  `json:"local"`
}

type vaultAgentRegistryData struct {
	ID                     string          `json:"id"`
	EntityID               string          `json:"entity_id"`
	Local                  *bool           `json:"local"`
	NoDefaultCeilingPolicy bool            `json:"no_default_ceiling_policy"`
	CeilingPolicies        json.RawMessage `json:"ceiling_policies"`
}

type vaultIdentityGroupData struct {
	ID              string          `json:"id"`
	NamespaceID     string          `json:"namespace_id"`
	Policies        json.RawMessage `json:"policies"`
	MemberEntityIDs json.RawMessage `json:"member_entity_ids"`
	ParentGroupIDs  json.RawMessage `json:"parent_group_ids"`
}

// VerifyHumanProjectionIdentity checks the native role and the exact alias
// in its installed mount. OpenBao's lookup only observes Identity, so a
// first-use subject can prove absence without logging in or creating an alias.
func (c *VaultMetadataClient) VerifyHumanProjectionIdentity(ctx context.Context, subjectID string) error {
	if c == nil || c.openBao == nil || c.openBao.HumanTokenPolicies == nil || ctx == nil || ctx.Err() != nil {
		return errVaultMetadataConfig
	}
	p := c.openBao
	if OpenBaoHumanPolicyName(p.HumanTokenPolicies.InstallationID, subjectID) == "" || len(c.subjectEntityIDs) != 0 {
		return errVaultMetadataScope
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	if err := c.VerifyProfile(ctx); err != nil {
		return err
	}
	sub, _ := strings.CutPrefix(subjectID, "user:")
	selector := struct {
		Name     string `json:"alias_name"`
		Accessor string `json:"alias_mount_accessor"`
	}{Name: sub, Accessor: p.MountAccessor}
	raw, err := json.Marshal(selector)
	if err != nil {
		return errVaultMetadataIO
	}
	// This stock endpoint uses POST for its two-parameter lookup.
	resp, err := c.request(ctx, http.MethodPost, "/v1/identity/lookup/entity", vaultProfileRead, raw)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := readHumanIdentity(ctx, resp)
	if err != nil || data == nil {
		return err
	}
	return p.verifyHumanIdentity(data, sub)
}

func readHumanIdentity(ctx context.Context, resp *http.Response) (map[string]json.RawMessage, error) {
	if resp.Header.Get("Content-Encoding") != "" || resp.ContentLength > maxVaultMetadataResponse ||
		(resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent) {
		return nil, errVaultMetadataIO
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxVaultMetadataResponse+1))
	if err != nil || len(raw) > maxVaultMetadataResponse || ctx.Err() != nil || !utf8.Valid(raw) {
		return nil, errVaultMetadataIO
	}
	if resp.StatusCode == http.StatusNoContent && len(raw) == 0 {
		return nil, nil
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || resp.StatusCode != http.StatusOK {
		return nil, errVaultMetadataIO
	}
	if _, err := jcs.Transform(raw); err != nil {
		return nil, errVaultMetadataIO
	}
	fields, ok := vaultMetadataObject(raw)
	if !ok || fields["errors"] != nil || vaultMetadataPresent(fields["auth"]) || vaultMetadataPresent(fields["wrap_info"]) ||
		(vaultMetadataPresent(fields["warnings"]) && !vaultMetadataEmptyArray(fields["warnings"])) {
		return nil, errVaultMetadataIO
	}
	data, ok := vaultMetadataObject(fields["data"])
	if !ok {
		return nil, errVaultMetadataIO
	}
	return data, nil
}

func (p OpenBaoJWTProfile) verifyHumanIdentity(data map[string]json.RawMessage, sub string) error {
	for _, field := range []string{"policies", "group_ids", "direct_group_ids", "inherited_group_ids", "merged_entity_ids"} {
		if value := data[field]; string(value) != "null" && !vaultMetadataEmptyArray(value) {
			return errVaultMetadataDrift
		}
	}
	var id, namespace string
	var disabled *bool
	var aliases []openBaoAliasData
	if json.Unmarshal(data["id"], &id) != nil || !vaultMetadataUUID.MatchString(id) ||
		json.Unmarshal(data["namespace_id"], &namespace) != nil || namespace != p.NamespaceID ||
		json.Unmarshal(data["disabled"], &disabled) != nil || disabled == nil || *disabled ||
		json.Unmarshal(data["aliases"], &aliases) != nil || len(aliases) != 1 {
		return errVaultMetadataDrift
	}
	alias := aliases[0]
	if !vaultMetadataUUID.MatchString(alias.ID) || !p.matchesAlias(alias, id, sub) ||
		(alias.NamespaceID != "" && alias.NamespaceID != p.NamespaceID) {
		return errVaultMetadataDrift
	}
	return nil
}

// ReadSubject reads the pinned entity, its single alias and complete group
// membership. In Vault's OAuth profile it also checks Agent Registry enrollment.
func (c *VaultMetadataClient) ReadSubject(ctx context.Context, subject string) (VaultSubject, bool, error) {
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil {
		return VaultSubject{}, false, errVaultMetadataIO
	}
	entityID, pinned := c.subjectEntityIDs[subject]
	if !pinned {
		return VaultSubject{}, false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	var entity vaultEntityData
	found, err := c.readData(ctx, "/v1/identity/entity/id/"+entityID, vaultMetadataAccess, &entity)
	if err != nil || !found {
		return VaultSubject{}, false, err
	}
	namespaceID := c.profile.NamespaceID
	if c.openBao != nil {
		namespaceID = c.openBao.NamespaceID
	}
	if entity.ID != entityID || entity.NamespaceID != namespaceID || entity.Disabled == nil || *entity.Disabled || len(entity.Aliases) != 1 {
		return VaultSubject{}, false, errVaultMetadataDrift
	}
	_, externalID, _ := strings.Cut(subject, ":")
	if c.openBao != nil {
		err = c.verifyOpenBaoAlias(ctx, entity, externalID)
	} else if err = c.verifyAlias(ctx, entity, externalID); err == nil {
		err = c.verifyRegistration(ctx, entityID)
	}
	if err != nil {
		return VaultSubject{}, false, err
	}
	policies, err := c.readEffectivePolicies(ctx, entity)
	if err != nil {
		return VaultSubject{}, false, err
	}
	if ctx.Err() != nil {
		return VaultSubject{}, false, errVaultMetadataIO
	}
	return VaultSubject{EntityID: entityID, EffectivePolicies: policies}, true, nil
}

func (c *VaultMetadataClient) verifyAlias(ctx context.Context, entity vaultEntityData, externalID string) error {
	var listed, alias vaultEntityAliasData
	if _, ok := vaultMetadataObject(entity.Aliases[0]); !ok || json.Unmarshal(entity.Aliases[0], &listed) != nil ||
		!vaultMetadataUUID.MatchString(listed.ID) || listed.CanonicalID != entity.ID || listed.MountAccessor != c.profile.mountAccessor() {
		return errVaultMetadataDrift
	}
	found, err := c.readData(ctx, "/v1/identity/entity-alias/id/"+listed.ID, vaultMetadataAccess, &alias)
	if err != nil {
		return err
	}
	if !found || alias.ID != listed.ID || alias.CanonicalID != entity.ID || alias.NamespaceID != c.profile.NamespaceID ||
		alias.MountAccessor != listed.MountAccessor || alias.Issuer != c.profile.Issuer || alias.ExternalID != externalID ||
		alias.Local == nil || *alias.Local != c.profile.Local {
		return errVaultMetadataDrift
	}
	return nil
}

func (c *VaultMetadataClient) verifyRegistration(ctx context.Context, entityID string) error {
	var registration vaultAgentRegistryData
	found, err := c.readData(ctx, "/v1/agent-registry/registration/entity-id/"+entityID, vaultMetadataAccess, &registration)
	if err != nil {
		return err
	}
	ceiling, ok := vaultMetadataStrings(registration.CeilingPolicies)
	if !found || !vaultMetadataUUID.MatchString(registration.ID) || registration.EntityID != entityID ||
		registration.Local == nil || *registration.Local != c.profile.Local || !registration.NoDefaultCeilingPolicy || !ok || len(ceiling) != 0 {
		return errVaultMetadataDrift
	}
	return nil
}

func (c *VaultMetadataClient) readEffectivePolicies(ctx context.Context, entity vaultEntityData) ([]string, error) {
	directPolicies, ok := vaultMetadataStrings(entity.Policies)
	if !ok || entity.Groups == nil || entity.DirectGroups == nil || entity.Inherited == nil {
		return nil, errVaultMetadataDrift
	}
	expectedGroups := make(map[string]bool, len(entity.Groups))
	for _, id := range entity.Groups {
		if !vaultMetadataUUID.MatchString(id) || expectedGroups[id] {
			return nil, errVaultMetadataDrift
		}
		expectedGroups[id] = true
	}
	groups := append(slices.Clone(entity.DirectGroups), entity.Inherited...)
	slices.Sort(groups)
	slices.Sort(entity.Groups)
	if !slices.Equal(groups, entity.Groups) {
		return nil, errVaultMetadataDrift
	}
	policies := make(map[string]struct{}, len(directPolicies))
	for _, policy := range directPolicies {
		policies[policy] = struct{}{}
	}
	seen := make(map[string]bool, len(entity.Groups))
	queue := slices.Clone(entity.DirectGroups)
	for len(queue) != 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		if !expectedGroups[id] {
			return nil, errVaultMetadataDrift
		}
		groupPolicies, parents, err := c.readGroupPolicies(ctx, entity, id)
		if err != nil {
			return nil, err
		}
		for _, policy := range groupPolicies {
			policies[policy] = struct{}{}
		}
		seen[id] = true
		queue = append(queue, parents...)
	}
	if len(seen) != len(expectedGroups) {
		return nil, errVaultMetadataDrift
	}
	return slices.Sorted(maps.Keys(policies)), nil
}

func (c *VaultMetadataClient) readGroupPolicies(ctx context.Context, entity vaultEntityData, id string) ([]string, []string, error) {
	var group vaultIdentityGroupData
	found, err := c.readData(ctx, "/v1/identity/group/id/"+id, vaultMetadataAccess, &group)
	if err != nil {
		return nil, nil, err
	}
	policies, havePolicies := vaultMetadataStrings(group.Policies)
	members, haveMembers := vaultMetadataStrings(group.MemberEntityIDs)
	parents, haveParents := vaultMetadataStrings(group.ParentGroupIDs)
	if !found || group.ID != id || group.NamespaceID != entity.NamespaceID || !havePolicies || !haveMembers || !haveParents ||
		slices.Contains(members, entity.ID) != slices.Contains(entity.DirectGroups, id) {
		return nil, nil, errVaultMetadataDrift
	}
	for _, policy := range policies {
		if strings.HasPrefix(policy, "iori-prj-v1-") {
			// A managed slot must attach to exactly its subject. Writing a
			// slot shared through a group could expand access for its members.
			return nil, nil, errVaultMetadataDrift
		}
	}
	return policies, parents, nil
}

func vaultMetadataStrings(raw json.RawMessage) ([]string, bool) {
	var values []string
	if json.Unmarshal(raw, &values) != nil {
		return nil, false
	}
	for _, value := range values {
		if value == "" || strings.TrimSpace(value) != value {
			return nil, false
		}
	}
	return values, true
}
