// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	baoAuditTokenFile    = "/var/run/iori/bao-auditor-auth/token"
	baoAuditTimeout      = 10 * time.Second
	baoAuditMaxBodyBytes = 64 << 10
)

var (
	errBaoAuditNotFound    = errors.New("HTTP 404")
	errBaoAuditForbidden   = errors.New("authorization rejected")
	errBaoAuditUnavailable = errors.New("audit request failed")
)

func openPlatformAudit(ctx context.Context) (platformKubernetesSession, func(), error) {
	return openPlatformKubernetesSession(ctx, FoundationAuditor(), baoAuditTokenFile)
}

func auditBaoFoundation(ctx context.Context, client platformKubernetesSession, roleWriter foundationRoleCreator, profile kindPKIProfile) error {
	ctx, cancel := context.WithTimeout(ctx, baoAuditTimeout)
	defer cancel()

	// Check the mandatory KV precondition before reading or creating any roles.
	config, err := readBaoAudit(ctx, client, FoundationKVConfigPath)
	if err != nil {
		return err
	}
	if config["cas_required"] != true {
		return fmt.Errorf("OpenBao foundation %s: cas_required must be true", FoundationKVConfigPath)
	}

	nativeJobs, err := ConfiguredNativeJobs()
	if err != nil {
		return err
	}
	var problems []error
	for _, expected := range baoFoundationAuditRoles(profile, nativeJobs) {
		if ctx.Err() != nil {
			return errors.Join(append(problems, ctx.Err())...)
		}
		path := expected.role.Path()
		actual, err := readBaoAudit(ctx, client, path)
		if roleWriter != nil && expected.createIfAbsent && errors.Is(err, errBaoAuditNotFound) && ctx.Err() == nil {
			writeErr := roleWriter(ctx, path, foundationRoleCreateParameters(expected.role))
			// A competing reconciliation or lost reply is acceptable only
			// after the read-only identity confirms the exact installed role.
			actual, err = readBaoAudit(ctx, client, path)
			if err != nil {
				err = errors.Join(writeErr, err)
			}
		}
		if err != nil {
			problems = append(problems, err)
			if errors.Is(err, errBaoAuditUnavailable) || errors.Is(err, errBaoAuditForbidden) {
				return errors.Join(problems...)
			}
			continue
		}
		if fields := expected.differentFields(actual); len(fields) != 0 {
			problems = append(problems, fmt.Errorf("OpenBao foundation %s: unexpected fields %v", path, fields))
		}
	}
	return errors.Join(problems...)
}

type baoAuditRole struct {
	role           FoundationRole
	audience       string
	ttl            int
	tokenType      string
	createIfAbsent bool
}

func baoFoundationAuditRoles(profile kindPKIProfile, nativeJobs bool) []baoAuditRole {
	var roles []baoAuditRole
	for _, role := range foundationConsumerRoles() {
		roles = append(roles, baoAuditRole{role: role, audience: role.Audience(), ttl: FoundationTokenTTLSeconds, createIfAbsent: true})
	}
	fixedRoles := []FoundationRole{FoundationProxyReader().Role, foundationOAuthPublisher(), foundationKanameSigning(), foundationPlatformKeyWriter(), authorizationControllerRole()}
	if gatewayBrowserEnabled() {
		fixedRoles = append(fixedRoles, foundationGatewayBrowserReader())
	}
	if nativeJobs {
		fixedRoles = append(fixedRoles, nativeJobSigningRole())
	}
	if profile == databaseKindPKIProfile {
		fixedRoles = append(fixedRoles, foundationD5LeaseSigner())
		for _, reader := range databaseV2MaterialReaders {
			fixedRoles = append(fixedRoles, reader.role)
		}
	}
	for _, role := range fixedRoles {
		roles = append(roles, baoAuditRole{role: role, audience: role.Audience(), ttl: FoundationTokenTTLSeconds})
	}
	for _, issuer := range profile.installationRoles(nativeJobs) {
		name := "bao-" + issuer.name
		role := FoundationRole{Name: name, Namespace: issuer.namespace, ServiceAccount: name}
		roles = append(roles, baoAuditRole{role: role, audience: "vault://" + role.Namespace + "/" + name, ttl: 60})
	}
	return roles
}

// OpenBao renders durations as integer seconds and includes token defaults in
// the role response even when the writes omitted them.
func (expected baoAuditRole) differentFields(data map[string]any) []string {
	ttl := json.Number(strconv.Itoa(expected.ttl))
	tokenType := expected.tokenType
	if tokenType == "" {
		tokenType = FoundationTokenType
	}
	boundCIDRs, hasBoundCIDRs := data["token_bound_cidrs"].([]any)
	var fields []string
	for _, field := range []struct {
		name  string
		match bool
	}{
		{"bound_service_account_names", baoAuditSingleton(data["bound_service_account_names"], expected.role.ServiceAccount)},
		{"bound_service_account_namespaces", baoAuditSingleton(data["bound_service_account_namespaces"], expected.role.Namespace)},
		{"bound_service_account_namespace_selector", data["bound_service_account_namespace_selector"] == ""},
		{"audience", data["audience"] == expected.audience},
		{"alias_name_source", data["alias_name_source"] == FoundationTokenAliasSource},
		{"token_policies", baoAuditSingleton(data["token_policies"], expected.role.Name)},
		{"token_no_default_policy", data["token_no_default_policy"] == true},
		{"token_ttl", data["token_ttl"] == ttl},
		{"token_max_ttl", data["token_max_ttl"] == ttl},
		{"token_type", data["token_type"] == tokenType},
		{"token_bound_cidrs", hasBoundCIDRs && len(boundCIDRs) == 0},
		{"token_explicit_max_ttl", data["token_explicit_max_ttl"] == json.Number("0")},
		{"token_period", data["token_period"] == json.Number("0")},
		{"token_num_uses", data["token_num_uses"] == json.Number("0")},
		{"token_strictly_bind_ip", data["token_strictly_bind_ip"] == false},
	} {
		if !field.match {
			fields = append(fields, field.name)
		}
	}
	return fields
}

func baoAuditSingleton(value any, expected string) bool {
	items, ok := value.([]any)
	return ok && len(items) == 1 && items[0] == expected
}

func readBaoAudit(ctx context.Context, client platformKubernetesSession, path string) (map[string]any, error) {
	if client.token == "" || client.bao.http == nil || !time.Now().Before(client.until) {
		return nil, errBaoAuditUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, client.until)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, client.bao.origin+"/v1/"+path, nil)
	if err != nil {
		return nil, fmt.Errorf("OpenBao foundation %s: invalid read request", path)
	}
	request.Header.Set("X-Vault-Request", "true")
	request.Header.Set("X-Vault-Token", client.token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := client.bao.http.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("OpenBao foundation %s: %w", path, errBaoAuditUnavailable)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("OpenBao foundation %s: %w (HTTP %d)", path, errBaoAuditForbidden, response.StatusCode)
	}
	// Stop the reconciliation on transient upstream failures. Absence is a
	// separate, explicitly validated OpenBao reply, never a proxy error page.
	if response.StatusCode >= 500 || response.StatusCode == http.StatusTooManyRequests {
		return nil, fmt.Errorf("OpenBao foundation %s: %w (HTTP %d)", path, errBaoAuditUnavailable, response.StatusCode)
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusNotFound {
		return nil, fmt.Errorf("OpenBao foundation %s: HTTP %d", path, response.StatusCode)
	}
	kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" || len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 {
		return nil, fmt.Errorf("OpenBao foundation %s: invalid audit response format", path)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, baoAuditMaxBodyBytes+1))
	defer clear(body)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || len(body) > baoAuditMaxBodyBytes {
		return nil, fmt.Errorf("OpenBao foundation %s: invalid audit response", path)
	}
	reply, err := nativecreate.DecodeObject(body)
	if response.StatusCode == http.StatusNotFound {
		messages, ok := reply["errors"].([]any)
		if err != nil || !ok || len(messages) != 0 || len(reply) != 1 {
			return nil, fmt.Errorf("OpenBao foundation %s: ambiguous HTTP 404", path)
		}
		return nil, fmt.Errorf("OpenBao foundation %s: %w", path, errBaoAuditNotFound)
	}
	data, ok := reply["data"].(map[string]any)
	if err != nil || !ok || reply["errors"] != nil || reply["auth"] != nil || reply["wrap_info"] != nil {
		return nil, fmt.Errorf("OpenBao foundation %s: invalid audit response", path)
	}
	return data, nil
}
