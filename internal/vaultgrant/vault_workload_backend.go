// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// The full workload may have 32 bindings with 2 KiB paths, and Vault can
// include the policy text both in data and at the top level of its response.
const maxNativeVaultWorkloadResponse = 256 << 10

var (
	workloadDNSLabel     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	workloadDNSSubdomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	workloadVaultName    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	workloadKVSegment    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
)

// VaultWorkloadBackendConfig pins the active Vault origin, Vault namespace,
// cluster's Kubernetes auth mount relative to auth/, and approved KV v2 mounts.
// Token needs read access to the exact auth mount, workload role and dedicated
// ACL metadata only.
// MaxTokenTTL sets the installation's upper bound for workload service tokens.
type VaultWorkloadBackendConfig struct {
	Origin, Namespace, KubernetesMount, Token string
	KVMounts                                  []string
	Roots                                     *x509.CertPool
	MaxTokenTTL                               time.Duration
}

// VaultWorkloadScope is the authoritative profile's exact role and KV data set.
// AccountID is the Kubernetes namespace and ApplicationID the ServiceAccount.
// If Policy is empty, the backend derives its name from the role's token policies.
type VaultWorkloadScope struct {
	AccountID, ApplicationID, Role, Policy, Audience string
	DataPaths                                        []string
}

// VaultWorkloadBackend reads native role and policy metadata. The installation
// owner is responsible for TokenReview configuration, uniqueness of audience and
// isolation of the effective Vault Identity grants and other login surfaces.
type VaultWorkloadBackend struct {
	metadata           nativeVaultMetadata
	kubernetesMount    string
	kvMounts           []string
	maxTokenTTLSeconds int64
}

func NewVaultWorkloadBackend(config VaultWorkloadBackendConfig) (*VaultWorkloadBackend, error) {
	if len(config.KVMounts) == 0 {
		return nil, errors.New("Vault workload metadata requires at least one approved KV mount")
	}
	if config.MaxTokenTTL <= 0 || config.MaxTokenTTL%time.Second != 0 {
		return nil, errors.New("Vault workload metadata requires a positive whole-second token TTL bound")
	}
	endpoint := vaultkv.Endpoint{Origin: config.Origin, Namespace: config.Namespace, JWTMount: config.KubernetesMount}
	for _, mount := range config.KVMounts {
		endpoint.KVMount = mount
		if err := endpoint.Validate(); err != nil {
			return nil, err
		}
	}
	metadata, err := newNativeVaultMetadata(endpoint, config.Roots, config.Token, maxNativeVaultWorkloadResponse)
	if err != nil {
		return nil, err
	}
	return &VaultWorkloadBackend{
		metadata: metadata, kubernetesMount: config.KubernetesMount, kvMounts: slices.Clone(config.KVMounts),
		maxTokenTTLSeconds: int64(config.MaxTokenTTL / time.Second),
	}, nil
}

func (b *VaultWorkloadBackend) Close() {
	if b != nil && b.metadata.client != nil {
		b.metadata.client.CloseIdleConnections()
	}
}

// VerifyWorkloadRole compares the role and its dedicated ACL to the approved
// profile. A native 404 for either object returns false, nil. Contradictory
// metadata returns ErrVaultRoleDrift. Failed or unrecognized reads return
// vaultkv.ErrUnavailable.
func (b *VaultWorkloadBackend) VerifyWorkloadRole(ctx context.Context, scope VaultWorkloadScope) (bool, error) {
	if b == nil || b.metadata.client == nil || ctx.Err() != nil {
		return false, vaultkv.ErrUnavailable
	}
	paths, err := b.workloadACLPaths(scope)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, maxWindow)
	defer cancel()

	rolePath := "/v1/auth/" + b.kubernetesMount + "/role/" + scope.Role
	role, err := b.metadata.read(ctx, rolePath)
	if err != nil || role == nil {
		return false, err
	}
	policyName, err := b.nativeWorkloadRolePolicy(role, scope)
	if err != nil {
		return false, err
	}
	if policyName != "" {
		policy, err := b.metadata.read(ctx, "/v1/sys/policies/acl/"+policyName)
		if err != nil || policy == nil {
			return false, err
		}
		literal, err := nativeVaultACLPolicy(policy, policyName)
		if err != nil {
			return false, err
		}
		if !matchesLiteralVaultPolicy(literal, paths) {
			return false, ErrVaultRoleDrift
		}
	}
	mount, err := b.metadata.read(ctx, "/v1/sys/mounts/auth/"+b.kubernetesMount)
	if err != nil || mount == nil {
		return false, err
	}
	if err := verifyWorkloadAuthMount(mount); err != nil {
		return false, err
	}
	// Confirm that the role still selects the ACL we just read and uses service
	// tokens under the observed mount configuration.
	currentRole, err := b.metadata.read(ctx, rolePath)
	if err != nil || currentRole == nil {
		return false, err
	}
	currentPolicy, err := b.nativeWorkloadRolePolicy(currentRole, scope)
	if err != nil {
		return false, err
	}
	if currentPolicy != policyName || !reflect.DeepEqual(role["data"], currentRole["data"]) {
		return false, ErrVaultRoleDrift
	}
	if ctx.Err() != nil {
		return false, vaultkv.ErrUnavailable
	}
	return true, nil
}

func verifyWorkloadAuthMount(reply map[string]any) error {
	data := reply["data"].(map[string]any)
	mountType, ok := data["type"].(string)
	if !ok || mountType == "" {
		return vaultkv.ErrUnavailable
	}
	if mountType != "kubernetes" {
		return ErrVaultRoleDrift
	}
	config, _ := data["config"].(map[string]any)
	tokenType, _ := config["token_type"].(string)
	// Both default modes honor the explicit service token type set on the role.
	switch tokenType {
	case "service", "default-service", "default-batch":
		return nil
	case "batch":
		return ErrVaultRoleDrift
	default:
		return vaultkv.ErrUnavailable
	}
}

func (b *VaultWorkloadBackend) workloadACLPaths(scope VaultWorkloadScope) (map[string]string, error) {
	if !workloadDNSLabel.MatchString(scope.AccountID) || len(scope.ApplicationID) > 253 || !workloadDNSSubdomain.MatchString(scope.ApplicationID) ||
		!workloadVaultName.MatchString(scope.Role) || (scope.Policy != "" && !dedicatedVaultPolicy(scope.Policy)) ||
		scope.Audience == "" || len(scope.Audience) > 2048 || !utf8.ValidString(scope.Audience) ||
		strings.ContainsFunc(scope.Audience, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return nil, ErrScope
	}
	paths := make(map[string]string, len(scope.DataPaths))
	for _, path := range scope.DataPaths {
		if len(path) > 2048 || !slices.ContainsFunc(b.kvMounts, func(mount string) bool {
			return strings.HasPrefix(path, mount+"/data/")
		}) {
			return nil, ErrScope
		}
		for segment := range strings.SplitSeq(path, "/") {
			if !workloadKVSegment.MatchString(segment) {
				return nil, ErrScope
			}
		}
		paths[path] = "read"
	}
	return paths, nil
}

func (b *VaultWorkloadBackend) nativeWorkloadRolePolicy(reply map[string]any, scope VaultWorkloadScope) (string, error) {
	mount, ok := reply["mount_type"].(string)
	if !ok || mount == "" {
		return "", vaultkv.ErrUnavailable
	}
	if mount != "kubernetes" {
		return "", ErrVaultRoleDrift
	}
	data := reply["data"].(map[string]any)
	for field := range data {
		switch field {
		case "bound_service_account_names", "bound_service_account_namespaces", "bound_service_account_namespace_selector",
			"audience", "alias_name_source", "alias_metadata", "token_policies", "token_no_default_policy",
			"token_bound_cidrs", "token_explicit_max_ttl", "token_max_ttl", "token_period", "token_type", "token_ttl", "token_num_uses",
			"bound_cidrs", "max_ttl", "num_uses", "period", "policies", "ttl":
		default:
			return "", vaultkv.ErrUnavailable
		}
	}
	names, namesOK := roleStringList(data, "bound_service_account_names")
	namespaces, namespacesOK := roleStringList(data, "bound_service_account_namespaces")
	policies, policiesOK := roleStringList(data, "token_policies")
	selector, selectorOK := data["bound_service_account_namespace_selector"].(string)
	aliasSource, aliasSourceOK := data["alias_name_source"].(string)
	aliasMetadata, aliasMetadataOK := data["alias_metadata"].(map[string]any)
	noDefault, noDefaultOK := data["token_no_default_policy"].(bool)
	if !namesOK || !namespacesOK || !policiesOK || data["token_policies"] == nil ||
		!selectorOK || !aliasSourceOK || !aliasMetadataOK || !noDefaultOK {
		return "", vaultkv.ErrUnavailable
	}
	// Native Vault omits audience when the role imposes no audience restriction.
	var audience string
	if value, exists := data["audience"]; exists {
		audience, ok = value.(string)
		if !ok {
			return "", vaultkv.ErrUnavailable
		}
	}
	if !slices.Equal(names, []string{scope.ApplicationID}) || !slices.Equal(namespaces, []string{scope.AccountID}) ||
		selector != "" || audience != scope.Audience || aliasSource != "serviceaccount_uid" || len(aliasMetadata) != 0 || !noDefault {
		return "", ErrVaultRoleDrift
	}
	if err := verifyWorkloadTokenLifetime(data, b.maxTokenTTLSeconds); err != nil {
		return "", err
	}
	if _, exists := data["policies"]; exists {
		legacy, ok := roleStringList(data, "policies")
		if !ok {
			return "", vaultkv.ErrUnavailable
		}
		if !slices.Equal(legacy, policies) {
			return "", ErrVaultRoleDrift
		}
	}
	if len(scope.DataPaths) == 0 && scope.Policy == "" && len(policies) == 0 {
		return "", nil
	}
	if len(policies) != 1 || !dedicatedVaultPolicy(policies[0]) || (scope.Policy != "" && policies[0] != scope.Policy) {
		return "", ErrVaultRoleDrift
	}
	return policies[0], nil
}

func verifyWorkloadTokenLifetime(data map[string]any, boundSeconds int64) error {
	tokenType, ok := data["token_type"].(string)
	if !ok || tokenType == "" {
		return vaultkv.ErrUnavailable
	}
	var ttl, maxTTL, explicitMaxTTL, period, numUses int64
	for _, field := range []struct {
		name, legacy string
		value        *int64
	}{
		{"token_ttl", "ttl", &ttl},
		{"token_max_ttl", "max_ttl", &maxTTL},
		{"token_explicit_max_ttl", "", &explicitMaxTTL},
		{"token_period", "period", &period},
		{"token_num_uses", "num_uses", &numUses},
	} {
		value, ok := nativeRoleInt(data[field.name])
		if !ok {
			return vaultkv.ErrUnavailable
		}
		*field.value = value
		if raw, exists := data[field.legacy]; field.legacy != "" && exists {
			legacy, ok := nativeRoleInt(raw)
			if !ok {
				return vaultkv.ErrUnavailable
			}
			if legacy != 0 && legacy != value {
				return ErrVaultRoleDrift
			}
		}
	}
	if tokenType != "service" || period != 0 || numUses < 0 ||
		ttl <= 0 || explicitMaxTTL < ttl || explicitMaxTTL > boundSeconds ||
		(maxTTL != 0 && (maxTTL < ttl || maxTTL > boundSeconds)) {
		return ErrVaultRoleDrift
	}
	return nil
}

func nativeRoleInt(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	integer, err := number.Int64()
	return integer, err == nil
}

func roleStringList(data map[string]any, field string) ([]string, bool) {
	value, exists := data[field]
	if value == nil {
		return nil, exists
	}
	list, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, len(list))
	for i, value := range list {
		item, ok := value.(string)
		if !ok {
			return nil, false
		}
		out[i] = item
	}
	return out, true
}

func dedicatedVaultPolicy(name string) bool {
	switch name {
	case "default", "root", "response-wrapping", "control-group":
		return false
	default:
		return workloadVaultName.MatchString(name)
	}
}
