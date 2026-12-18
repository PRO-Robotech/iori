// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

var routeIssuerAccessor = regexp.MustCompile(`\{\{identity\.entity\.aliases\.(auth_kubernetes_[a-zA-Z0-9_-]+)\.metadata\.service_account_namespace\}\}`)

type routeIssuerAuthority struct {
	Accessor string `json:"accessor"`
	IssuerID string `json:"issuerId"`
}

func (a routeIssuerAuthority) valid() bool {
	return strings.HasPrefix(a.Accessor, "auth_kubernetes_") && jwsv1.ValidID(a.Accessor) && entityID.MatchString(a.IssuerID)
}

type routeIssuerOpenBaoRole struct {
	path       string
	parameters map[string]string
	matches    func(map[string]any, map[string]string) bool
}

func routeIssuerOpenBaoRoles(p kubeobserve.ManagedHTTPSIssuerPlan, authority routeIssuerAuthority) ([]routeIssuerOpenBaoRole, error) {
	role, ok := strings.CutPrefix(p.SignPath, managedHTTPSRouteSignPrefix)
	if !ok || role != p.Namespace+"-"+p.ServiceAccount || p.Hostname != p.ServiceAccount+"."+p.HostSuffix {
		return nil, errors.New("managed HTTPS sign path is outside its authenticated Kubernetes identity")
	}
	return []routeIssuerOpenBaoRole{
		{managedHTTPSPKIRolePrefix + role, routeIssuerPKIParameters(authority.Accessor, p.HostSuffix, authority.IssuerID), matchRouteIssuerPKIRole},
		{managedHTTPSAuthRolePrefix + p.Name, routeIssuerAuthParameters(p.Namespace, p.ServiceAccount, "vault://"+p.Namespace+"/"+p.Name), matchRouteIssuerAuthRole},
	}, nil
}

func (o *ManagedHTTPSIssuerOwner) verifyRouteIssuerAuthority(ctx context.Context, suffix string) (routeIssuerAuthority, error) {
	data, err := routeIssuerBaoRequest(ctx, o.reader, http.MethodGet, managedHTTPSIssuerPath, nil)
	if err != nil {
		return routeIssuerAuthority{}, err
	}
	public, err := json.Marshal(data)
	if err != nil {
		return routeIssuerAuthority{}, errors.New("invalid OpenBao managed HTTPS issuer response")
	}
	var issuer kindPKIIssuerData
	if json.Unmarshal(public, &issuer) != nil || len(issuer.PrivateKey) != 0 || !entityID.MatchString(issuer.IssuerID) {
		return routeIssuerAuthority{}, errors.New("invalid OpenBao managed HTTPS issuer identity")
	}
	now := time.Now()
	cert, err := kindIntermediate(o.signingRoot, issuer.Certificate, kindRouteIssuerAuthority, now)
	if err != nil || !kindRouteDNSZone(suffix) || !kindRouteIssuerDNSConstraint(cert, "."+suffix) ||
		!kindPKIChain(issuer.Chain, cert, o.signingRoot) {
		return routeIssuerAuthority{}, errors.New("invalid OpenBao managed HTTPS issuing chain or DNS constraint")
	}
	data, err = routeIssuerBaoRequest(ctx, o.reader, http.MethodGet, managedHTTPSPolicyPrefix+managedHTTPSRouteSigner, nil)
	if err != nil {
		return routeIssuerAuthority{}, err
	}
	sign, _ := data["policy"].(string)
	match := routeIssuerAccessor.FindStringSubmatch(sign)
	if len(match) != 2 {
		return routeIssuerAuthority{}, errors.New("invalid OpenBao managed HTTPS sign policy identity")
	}
	policies, err := routeIssuerPolicies(match[1], suffix, issuer.IssuerID)
	if err != nil || sign != policies[managedHTTPSRouteSigner] {
		return routeIssuerAuthority{}, errors.New("OpenBao managed HTTPS sign policy differs from the installed authority")
	}
	data, err = routeIssuerBaoRequest(ctx, o.reader, http.MethodGet, managedHTTPSPolicyPrefix+ManagedHTTPSIssuerOwnerRole, nil)
	if err != nil {
		return routeIssuerAuthority{}, err
	}
	if data["policy"] != policies[ManagedHTTPSIssuerOwnerRole] {
		return routeIssuerAuthority{}, errors.New("OpenBao managed HTTPS writer policy differs from the installed authority")
	}
	return routeIssuerAuthority{Accessor: match[1], IssuerID: issuer.IssuerID}, nil
}

func (o *ManagedHTTPSIssuerOwner) ensureRouteIssuerRole(ctx context.Context, role routeIssuerOpenBaoRole, check routeIssuerCheck) error {
	data, err := routeIssuerBaoRequest(ctx, o.reader, http.MethodGet, role.path, nil)
	if errors.Is(err, errManagedHTTPSBaoMissing) {
		if err := check(ctx); err != nil {
			return err
		}
		_, writeErr := routeIssuerBaoRequest(ctx, o.writer, http.MethodPost, role.path, role.parameters)
		data, err = routeIssuerBaoRequest(ctx, o.reader, http.MethodGet, role.path, nil)
		if err != nil {
			return errors.Join(writeErr, err)
		}
	}
	if err != nil {
		return err
	}
	if !role.matches(data, role.parameters) {
		return errors.New("OpenBao managed HTTPS role differs from its authorized configuration")
	}
	return ctx.Err()
}

func matchRouteIssuerPKIRole(data map[string]any, parameters map[string]string) bool {
	for field, want := range parameters {
		var matches bool
		switch field {
		case "ttl", "max_ttl":
			duration, _ := data[field].(string)
			parsed, err := time.ParseDuration(duration)
			matches = data[field] == json.Number("86400") || (err == nil && parsed == 24*time.Hour)
		case "key_bits":
			matches = data[field] == json.Number(want)
		case "allowed_domains", "key_usage":
			matches = baoAuditSingleton(data[field], want)
		case "allowed_uri_sans", "allowed_other_sans", "allowed_user_ids", "ext_key_usage", "ext_key_usage_oids":
			matches = emptyRouteIssuerField(data[field])
		default:
			switch want {
			case "true":
				matches = data[field] == true
			case "false":
				matches = data[field] == false
			default:
				matches = data[field] == want
			}
		}
		if !matches {
			return false
		}
	}
	for _, field := range []string{"allowed_serial_numbers", "organization", "ou", "country", "locality", "province", "street_address", "postal_code", "policy_identifiers"} {
		if !emptyRouteIssuerField(data[field]) {
			return false
		}
	}
	return true
}

func matchRouteIssuerAuthRole(data map[string]any, parameters map[string]string) bool {
	for field, value := range parameters {
		var matches bool
		switch field {
		case "bound_service_account_names", "bound_service_account_namespaces", "token_policies":
			matches = baoAuditSingleton(data[field], value)
		case "token_ttl", "token_max_ttl":
			matches = data[field] == json.Number("60")
		case "token_no_default_policy":
			matches = data[field] == true
		default:
			matches = data[field] == value
		}
		if !matches {
			return false
		}
	}
	return emptyRouteIssuerField(data["token_bound_cidrs"]) && data["token_explicit_max_ttl"] == json.Number("0") &&
		data["token_num_uses"] == json.Number("0") && data["token_period"] == json.Number("0") && data["token_strictly_bind_ip"] == false
}

func emptyRouteIssuerField(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	default:
		return false
	}
}
