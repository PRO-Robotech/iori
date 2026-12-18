// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	ManagedHTTPSIssuerOwnerRole  = "iori-managed-https-issuer-owner"
	ManagedHTTPSIssuerReaderRole = "iori-managed-https-issuer-reader"
	managedHTTPSRouteSigner      = "iori-managed-https-sign"
	managedHTTPSAuthRolePrefix   = "auth/k8s-managed-https/role/"
	managedHTTPSPKIRolePrefix    = kubeobserve.ManagedHTTPSVaultPKIMount + "/roles/"
	managedHTTPSIssuerPath       = kubeobserve.ManagedHTTPSVaultPKIMount + "/issuer/default"
	managedHTTPSRouteSignPrefix  = kubeobserve.ManagedHTTPSVaultPKIMount + "/sign/"
	managedHTTPSPolicyPrefix     = "sys/policies/acl/"
	managedHTTPSCertTTL          = "24h0m0s"
)

type routeIssuerACL struct {
	Capabilities []string            `json:"capabilities"`
	Required     []string            `json:"required_parameters,omitempty"`
	Allowed      map[string][]string `json:"allowed_parameters,omitempty"`
	Denied       map[string][]string `json:"denied_parameters,omitempty"`
}

func managedHTTPSIssuerIdentity(role string) FoundationRole {
	return FoundationRole{Name: role, Namespace: openBaoNamespace, ServiceAccount: ManagedHTTPSIssuerOwnerRole}
}

func routeIssuerAlias(accessor, field string) string {
	return "{{identity.entity.aliases." + accessor + ".metadata." + field + "}}"
}

func routeIssuerPolicies(accessor, suffix, issuerID string) (map[string]string, error) {
	if !strings.HasPrefix(accessor, "auth_kubernetes_") || !jwsv1.ValidID(accessor) || !kindRouteDNSZone(suffix) || !entityID.MatchString(issuerID) {
		return nil, errors.New("invalid OpenBao managed HTTPS policy inputs")
	}
	signPath := managedHTTPSRouteSignPrefix + routeIssuerAlias(accessor, "service_account_namespace") + "-" + routeIssuerAlias(accessor, "service_account_name")
	// cert-manager sends a CSR and the separately validated DNS names. The PKI
	// role ignores all names and extensions in the CSR. The ACL disallows the
	// email and list syntax that the legacy PKI signing endpoint also accepts.
	sign := routeIssuerACL{
		Capabilities: []string{"update"},
		Required:     []string{"alt_names", "csr", "exclude_cn_from_sans", "ttl"},
		Allowed: map[string][]string{
			"alt_names": {"*." + suffix}, "csr": {}, "exclude_cn_from_sans": {"true"}, "ttl": {managedHTTPSCertTTL},
			"common_name": {""}, "ip_sans": {""}, "uri_sans": {""},
		},
		Denied: map[string][]string{"alt_names": {"*,*", "*@*"}},
	}
	read := routeIssuerACL{Capabilities: []string{"read"}}
	writerAuth := routeIssuerWriteACL(routeIssuerAuthParameters("acc*", "iori-web-*", "vault://acc*"))
	writerAuth.Denied = map[string][]string{
		"bound_service_account_names":      {"*,*", "***", "*?*", "*[*", "*{*", "*\\*"},
		"bound_service_account_namespaces": {"*,*", "***", "*?*", "*[*", "*{*", "*\\*"},
		"audience":                         {"*,*"},
	}
	policies := map[string]map[string]routeIssuerACL{
		managedHTTPSRouteSigner: {signPath: sign},
		ManagedHTTPSIssuerOwnerRole: {
			managedHTTPSPKIRolePrefix + "+":               routeIssuerWriteACL(routeIssuerPKIParameters(accessor, suffix, issuerID)),
			managedHTTPSAuthRolePrefix + "bao-iori-web-*": writerAuth,
		},
		ManagedHTTPSIssuerReaderRole: {
			managedHTTPSPKIRolePrefix + "+":                        read,
			managedHTTPSAuthRolePrefix + "bao-iori-web-*":          read,
			managedHTTPSIssuerPath:                                 read,
			managedHTTPSPolicyPrefix + managedHTTPSRouteSigner:     read,
			managedHTTPSPolicyPrefix + ManagedHTTPSIssuerOwnerRole: read,
		},
	}
	out := make(map[string]string, len(policies))
	for name, policy := range policies {
		raw, err := json.Marshal(map[string]any{"path": policy})
		if err != nil {
			return nil, errors.New("encode OpenBao managed HTTPS policy")
		}
		out[name] = string(raw)
	}
	return out, nil
}

func routeIssuerWriteACL(parameters map[string]string) routeIssuerACL {
	allowed := make(map[string][]string, len(parameters))
	for field, value := range parameters {
		allowed[field] = []string{value}
	}
	return routeIssuerACL{Capabilities: []string{"create", "update", "delete"}, Required: slices.Sorted(maps.Keys(parameters)), Allowed: allowed}
}

// Pass constrained values as strings so the ACL matches them before the
// auth and PKI backends parse booleans, durations and singleton lists.
func routeIssuerPKIParameters(accessor, suffix, issuerID string) map[string]string {
	return map[string]string{
		"issuer_ref": issuerID, "ttl": managedHTTPSCertTTL, "max_ttl": managedHTTPSCertTTL,
		"key_type": "ec", "key_bits": "256", "key_usage": "DigitalSignature",
		"require_cn": "false", "use_csr_common_name": "false", "use_csr_sans": "false",
		"allow_any_name": "false", "allow_localhost": "false", "allow_token_displayname": "false",
		"allow_bare_domains": "true", "allowed_domains": routeIssuerAlias(accessor, "service_account_name") + "." + suffix,
		"allowed_domains_template": "true", "allow_subdomains": "false", "allow_glob_domains": "false",
		"allow_globs_in_identity_templates": "false",
		"allow_wildcard_certificates":       "false", "enforce_hostnames": "true", "allow_ip_sans": "false",
		"allowed_uri_sans": "", "allowed_uri_sans_template": "false", "allowed_other_sans": "", "allowed_user_ids": "",
		"server_flag": "true", "client_flag": "false", "code_signing_flag": "false", "email_protection_flag": "false",
		"basic_constraints_valid_for_non_ca": "true", "generate_lease": "false", "no_store": "false",
		"not_before_bound": "forbid", "not_after_bound": "forbid", "ext_key_usage": "", "ext_key_usage_oids": "",
	}
}

func routeIssuerAuthParameters(namespace, serviceAccount, audience string) map[string]string {
	return map[string]string{
		"bound_service_account_names": serviceAccount, "bound_service_account_namespaces": namespace, "audience": audience,
		"alias_name_source": FoundationTokenAliasSource, "token_policies": managedHTTPSRouteSigner,
		"bound_service_account_namespace_selector": "", "token_no_default_policy": "true", "token_ttl": "60s",
		"token_max_ttl": "60s", "token_type": FoundationTokenType,
	}
}
