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
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	baoAuditSocket       = "/var/run/iori/bao-agent/auditor.sock"
	baoAuditTimeout      = 10 * time.Second
	baoAuditMaxBodyBytes = 64 << 10
)

var (
	errBaoAuditNotFound    = errors.New("HTTP 404")
	errBaoAuditForbidden   = errors.New("HTTP 403")
	errBaoAuditUnavailable = errors.New("Agent request failed")
)

func auditBaoFoundation(ctx context.Context, client *http.Client, roleWriter foundationRoleCreator, profile kindPKIProfile) error {
	ctx, cancel := context.WithTimeout(ctx, baoAuditTimeout)
	defer cancel()

	// The Agent may already accept local traffic while its upstream TLS
	// listener or Kubernetes login is still starting. One failed KV check
	// must not fan out to every role through the same unavailable Agent.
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
			// after the read-only Agent confirms the exact installed role.
			actual, err = readBaoAudit(ctx, client, path)
			if err != nil {
				err = errors.Join(writeErr, err)
			}
		}
		if err != nil {
			problems = append(problems, err)
			if errors.Is(err, errBaoAuditUnavailable) {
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
	createIfAbsent bool
}

func baoFoundationAuditRoles(profile kindPKIProfile, nativeJobs bool) []baoAuditRole {
	var roles []baoAuditRole
	for _, role := range foundationConsumerRoles() {
		roles = append(roles, baoAuditRole{role: role, audience: role.Audience(), ttl: FoundationTokenTTLSeconds, createIfAbsent: true})
	}
	fixedRoles := []FoundationRole{FoundationProxyReader().Role, foundationOAuthInitializer(), foundationKanameSigning(), authorizationControllerRole()}
	if nativeJobs {
		fixedRoles = append(fixedRoles, nativeJobSigningRole())
	}
	if profile == databaseKindPKIProfile {
		fixedRoles = append(fixedRoles, foundationD5LeaseKeyInitializer(), foundationD5LeaseSigner())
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
		{"token_type", data["token_type"] == FoundationTokenType},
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

func readBaoAudit(ctx context.Context, client *http.Client, path string) (map[string]any, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost/v1/"+path, nil)
	if err != nil {
		return nil, fmt.Errorf("OpenBao foundation %s: invalid read request", path)
	}
	request.Header.Set("X-Vault-Request", "true")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("OpenBao foundation %s: %w", path, errBaoAuditUnavailable)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("OpenBao foundation %s: %w", path, errBaoAuditForbidden)
	}
	if response.StatusCode == http.StatusNotFound {
		if path == platformHumanRolePath {
			return nil, errPlatformRoleMissing
		}
		return nil, fmt.Errorf("OpenBao foundation %s: %w", path, errBaoAuditNotFound)
	}
	// The Agent returns HTTP 500 when forwarding fails without an OpenBao response.
	if response.StatusCode == http.StatusInternalServerError {
		return nil, fmt.Errorf("OpenBao foundation %s: %w (HTTP %d)", path, errBaoAuditUnavailable, response.StatusCode)
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OpenBao foundation %s: HTTP %d", path, response.StatusCode)
	}
	kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return nil, fmt.Errorf("OpenBao foundation %s: invalid Agent response format", path)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, baoAuditMaxBodyBytes+1))
	defer clear(body)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || len(body) > baoAuditMaxBodyBytes {
		return nil, fmt.Errorf("OpenBao foundation %s: invalid Agent response", path)
	}
	reply, err := nativecreate.DecodeObject(body)
	data, ok := reply["data"].(map[string]any)
	if err != nil || !ok || reply["errors"] != nil || reply["auth"] != nil {
		return nil, fmt.Errorf("OpenBao foundation %s: invalid Agent response", path)
	}
	return data, nil
}

func newAuditAgentClient(socket string) *http.Client {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &http.Client{
		Timeout:   apiTimeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
