// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/x509"
	"errors"
	"regexp"
	"slices"
	"strings"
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
// Token needs read access to the workload role and dedicated ACL metadata only.
type VaultWorkloadBackendConfig struct {
	Origin, Namespace, KubernetesMount, Token string
	KVMounts                                  []string
	Roots                                     *x509.CertPool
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
	metadata        nativeVaultMetadata
	kubernetesMount string
	kvMounts        []string
}

func NewVaultWorkloadBackend(config VaultWorkloadBackendConfig) (*VaultWorkloadBackend, error) {
	if len(config.KVMounts) == 0 {
		return nil, errors.New("Vault workload metadata requires at least one approved KV mount")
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

	role, err := b.metadata.read(ctx, "/v1/auth/"+b.kubernetesMount+"/role/"+scope.Role)
	if err != nil || role == nil {
		return false, err
	}
	policyName, err := nativeWorkloadRolePolicy(role, scope)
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
	if ctx.Err() != nil {
		return false, vaultkv.ErrUnavailable
	}
	return true, nil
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

func nativeWorkloadRolePolicy(reply map[string]any, scope VaultWorkloadScope) (string, error) {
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
