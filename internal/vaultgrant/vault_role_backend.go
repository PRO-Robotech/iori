// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"text/scanner"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const maxNativeVaultRoleResponse = 32 << 10

var (
	// ErrVaultRoleDrift marks an existing role or ACL that differs from the derived scope.
	ErrVaultRoleDrift = errors.New("Vault role or ACL differs from approved scope")
	vaultRoleToken    = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// VaultRoleBackendConfig pins the active Vault origin, namespace, JWT mount
// and approved profile. Token must have read access to Iori role and policy
// metadata only.
type VaultRoleBackendConfig struct {
	Origin, Namespace, JWTMount, Token string
	Roots                              *x509.CertPool
	Profile                            Profile
}

// VaultRoleBackend reads native Vault metadata for derived Iori roles.
type VaultRoleBackend struct {
	endpoint vaultkv.Endpoint
	profile  Profile
	metadata nativeVaultMetadata
}

type nativeVaultMetadata struct {
	origin    url.URL
	client    *http.Client
	token     string
	namespace string
	bodyLimit int64
}

func NewVaultRoleBackend(config VaultRoleBackendConfig) (*VaultRoleBackend, error) {
	endpoint := vaultkv.Endpoint{
		Origin: config.Origin, Namespace: config.Namespace, JWTMount: config.JWTMount, KVMount: config.Profile.KVMount,
	}
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	if config.Profile.AuthMode != "" || !validScopeProfile(config.Profile) {
		return nil, errors.New("invalid Vault role metadata configuration")
	}
	metadata, err := newNativeVaultMetadata(endpoint, config.Roots, config.Token, maxNativeVaultRoleResponse)
	if err != nil {
		return nil, err
	}
	return &VaultRoleBackend{endpoint: endpoint, profile: config.Profile, metadata: metadata}, nil
}

func newNativeVaultMetadata(endpoint vaultkv.Endpoint, roots *x509.CertPool, token string, bodyLimit int64) (nativeVaultMetadata, error) {
	if roots == nil || len(token) > 16<<10 || !vaultRoleToken.MatchString(token) {
		return nativeVaultMetadata{}, errors.New("invalid Vault role metadata configuration")
	}
	origin, err := url.Parse(endpoint.Origin)
	if err != nil {
		return nativeVaultMetadata{}, errors.New("invalid Vault role metadata origin")
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	client := &http.Client{
		Timeout: maxWindow,
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: maxWindow}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots.Clone()},
			TLSHandshakeTimeout:    maxWindow,
			ResponseHeaderTimeout:  maxWindow,
			MaxResponseHeaderBytes: maxNativeVaultRoleResponse,
			DisableCompression:     true,
			Protocols:              protocols,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return nativeVaultMetadata{origin: *origin, client: client, token: token, namespace: endpoint.Namespace, bodyLimit: bodyLimit}, nil
}

func (b *VaultRoleBackend) Close() {
	if b != nil && b.metadata.client != nil {
		b.metadata.client.CloseIdleConnections()
	}
}

// VerifyRole reads both exact metadata objects. A Vault-confirmed absence
// returns false. Unexpected HTTP responses fail as unavailable, and an existing
// object with a different authorization profile fails as drift.
func (b *VaultRoleBackend) VerifyRole(ctx context.Context, scope Scope) (bool, error) {
	if b == nil || b.metadata.client == nil || ctx.Err() != nil {
		return false, vaultkv.ErrUnavailable
	}
	if !vaultRoleScopeMatches(scope, b.profile) {
		return false, ErrScope
	}

	ctx, cancel := context.WithTimeout(ctx, maxWindow)
	defer cancel()
	role, err := b.metadata.read(ctx, "/v1/auth/"+b.endpoint.JWTMount+"/role/"+scope.Role)
	if err != nil {
		return false, err
	}
	if role != nil && !matchesNativeVaultRole(role, scope) {
		return false, ErrVaultRoleDrift
	}
	policy, err := b.metadata.read(ctx, "/v1/sys/policies/acl/"+scope.Policy)
	if err != nil {
		return false, err
	}
	if policy != nil && !matchesNativeVaultACL(policy, scope) {
		return false, ErrVaultRoleDrift
	}
	if ctx.Err() != nil {
		return false, vaultkv.ErrUnavailable
	}
	return role != nil && policy != nil, nil
}

func vaultRoleScopeMatches(scope Scope, profile Profile) bool {
	if scope.InstallationID != profile.InstallationID || scope.VaultProfileDigest != profile.VaultProfileDigest ||
		scope.VaultAudience != profile.VaultAudience {
		return false
	}
	selection := roleOwnerScope{
		AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID,
		EnvironmentID: scope.EnvironmentID, Kind: scope.Kind, ResourceID: scope.ResourceID, ResourceVersion: scope.Version,
		RPC: scope.RPC, Purpose: scope.Purpose, Operation: scope.Operation,
	}
	if isScopeMutation(scope.Purpose) {
		selection.SubjectID, selection.ClientID, selection.IntentID = scope.SubjectID, scope.ClientID, scope.IntentID
	}
	expected, err := deriveProjectedRole(roleOwnerRequest{AttemptID: scope.AttemptID, Scope: selection}, profile)
	return err == nil && scope.Role == expected.Role && scope.Policy == expected.Policy && scope.RoleDigest == expected.RoleDigest &&
		scope.AuthzObject == expected.AuthzObject && scope.Relation == expected.Relation && scope.VaultPath == expected.VaultPath &&
		scope.ACL == expected.ACL && scope.ACLDigest == expected.ACLDigest && reflect.DeepEqual(scope.RoleProfile, expected.RoleProfile)
}

func (b *nativeVaultMetadata) read(ctx context.Context, path string) (map[string]any, error) {
	endpoint := b.origin
	endpoint.Path = path
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-cache, no-store")
	request.Header.Set("X-Vault-Token", b.token)
	if b.namespace != "" {
		request.Header.Set("X-Vault-Namespace", b.namespace)
	}
	response, err := b.client.Do(request)
	if err != nil {
		return nil, vaultkv.ErrUnavailable
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.Header.Get("Content-Encoding") != "" ||
		response.ContentLength > b.bodyLimit {
		return nil, vaultkv.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, b.bodyLimit+1))
	if err != nil || int64(len(raw)) > b.bodyLimit || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	reply, ok := nativeVaultRoleObject(raw)
	if !ok {
		return nil, vaultkv.ErrUnavailable
	}
	if response.StatusCode == http.StatusNotFound && len(reply) == 1 && reflect.DeepEqual(reply["errors"], []any{}) {
		return nil, nil
	}
	_, hasErrors := reply["errors"]
	_, hasData := reply["data"].(map[string]any)
	if response.StatusCode != http.StatusOK || hasErrors || !hasData || reply["auth"] != nil || reply["wrap_info"] != nil {
		return nil, vaultkv.ErrUnavailable
	}
	return reply, nil
}

func nativeVaultRoleObject(raw []byte) (map[string]any, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	// JCS validates duplicate keys throughout the document. Decode the original
	// bytes to retain exact JSON number types and spelling.
	if _, err := jcs.Transform(raw); err != nil {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil || value == nil {
		return nil, false
	}
	return value, true
}

func matchesNativeVaultRole(reply map[string]any, scope Scope) bool {
	if mount, exists := reply["mount_type"]; exists && mount != "jwt" {
		return false
	}
	actual := reply["data"].(map[string]any)
	raw, err := json.Marshal(scope.RoleProfile)
	if err != nil {
		return false
	}
	expected, ok := nativeVaultRoleObject(raw)
	if !ok {
		return false
	}
	delete(expected, "vault_profile_digest")
	delete(expected, "acl_digest")
	// The role name depends on the digest and is therefore present only in
	// the installed role, outside the digest's bound-claims preimage.
	claims, ok := expected["bound_claims"].(map[string]any)
	if !ok {
		return false
	}
	claims["role"] = scope.Role
	expected["token_policies"] = []any{scope.Policy}
	expected["token_max_ttl"] = json.Number("0")
	expected["token_bound_cidrs"] = []any{}
	expected["groups_claim"] = ""
	expected["user_claim_json_pointer"] = false
	expected["verbose_oidc_logging"] = false
	expected["max_age"] = json.Number("0")
	expected["alias_metadata"] = map[string]any{}

	// The JWT plugin can represent these unset map/list options as null or
	// empty containers. Both forms disable the option.
	for field, empty := range map[string]any{"claim_mappings": map[string]any{}, "allowed_redirect_uris": []any{}, "oidc_scopes": []any{}} {
		value, exists := actual[field]
		if !exists || (value != nil && !reflect.DeepEqual(value, empty)) {
			return false
		}
		expected[field] = value
	}
	return reflect.DeepEqual(actual, expected)
}

func matchesNativeVaultACL(reply map[string]any, scope Scope) bool {
	policy, err := nativeVaultACLPolicy(reply, scope.Policy)
	return err == nil && matchesLiteralVaultPolicy(policy, map[string]string{scope.ACL.Path: scope.ACL.Capability})
}

func nativeVaultACLPolicy(reply map[string]any, name string) (string, error) {
	data := reply["data"].(map[string]any)
	policy, ok := data["policy"].(string)
	actual, hasName := data["name"].(string)
	if !ok || !hasName || len(data) != 2 {
		return "", vaultkv.ErrUnavailable
	}
	if actual != name {
		return "", ErrVaultRoleDrift
	}
	// Some Vault system handlers also place these fields at the top level.
	for _, field := range []string{"name", "policy"} {
		if duplicate, exists := reply[field]; exists && !reflect.DeepEqual(duplicate, data[field]) {
			return "", vaultkv.ErrUnavailable
		}
	}
	return policy, nil
}

func matchesLiteralVaultPolicy(policy string, paths map[string]string) bool {
	if !strings.HasPrefix(strings.TrimSpace(policy), "{") {
		return matchesLiteralVaultHCL(policy, paths)
	}
	object, ok := nativeVaultRoleObject([]byte(policy))
	if !ok {
		return false
	}
	wantedPaths := make(map[string]any, len(paths))
	for path, capability := range paths {
		wantedPaths[path] = map[string]any{"capabilities": []any{capability}}
	}
	if len(paths) == 0 && len(object) == 0 {
		return true
	}
	want := map[string]any{"path": wantedPaths}
	return reflect.DeepEqual(object, want)
}

func matchesLiteralVaultHCL(policy string, paths map[string]string) bool {
	var lexer scanner.Scanner
	lexer.Init(strings.NewReader(policy))
	lexer.Mode = scanner.ScanIdents | scanner.ScanStrings | scanner.ScanComments | scanner.SkipComments
	var invalid bool
	lexer.Error = func(*scanner.Scanner, string) { invalid = true }
	next := func() rune {
		token := lexer.Scan()
		for token == '#' {
			for r := lexer.Peek(); r != scanner.EOF && r != '\n'; r = lexer.Peek() {
				lexer.Next()
			}
			token = lexer.Scan()
		}
		return token
	}
	seen := make(map[string]bool, len(paths))
	for token := next(); token != scanner.EOF; token = next() {
		if lexer.TokenText() != "path" || next() != scanner.String {
			return false
		}
		literal := lexer.TokenText()
		path, err := strconv.Unquote(literal)
		capability, expected := paths[path]
		if err != nil || !expected || seen[path] || literal != strconv.Quote(path) {
			return false
		}
		seen[path] = true
		for _, want := range []string{"{", "capabilities", "=", "[", strconv.Quote(capability)} {
			if next() == scanner.EOF || lexer.TokenText() != want {
				return false
			}
		}
		end := next()
		if end == ',' {
			end = next()
		}
		if end != ']' || next() != '}' {
			return false
		}
	}
	return len(seen) == len(paths) && !invalid
}
