// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"text/scanner"
	"time"
)

func (r *OpenBaoBindingEnrollmentReader) readNative(ctx context.Context, credential OpenBaoBindingNativeRequestCredential) map[string]any {
	return r.readNativeMountType(ctx, credential, "")
}

func (r *OpenBaoBindingEnrollmentReader) readNativeMountType(ctx context.Context, credential OpenBaoBindingNativeRequestCredential, mountType string) map[string]any {
	ctx, cancel := context.WithDeadline(ctx, credential.ExpiresAt)
	defer cancel()
	endpoint := r.origin
	endpoint.Path = "/v1/" + credential.Path
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-cache, no-store")
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	request.Header.Set("X-Vault-Token", credential.Token)
	if credential.Namespace != "" {
		request.Header.Set("X-Vault-Namespace", credential.Namespace)
	}
	response, err := r.client.Do(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.StatusCode != http.StatusOK ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoBindingResponse {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoBindingResponse+1))
	defer clear(raw)
	if err != nil || len(raw) > maxOpenBaoBindingResponse || ctx.Err() != nil {
		return nil
	}
	return openBaoEnrollmentData(raw, mountType)
}

func openBaoEnrollmentData(raw []byte, mountType string) map[string]any {
	root := jsonObject(raw)
	data, _ := root["data"].(map[string]any)
	id, _ := root["request_id"].(string)
	warnings, _ := root["warnings"].([]any)
	if data == nil || !openBaoRequestID.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" ||
		root["lease_id"] != "" || root["lease_duration"] != json.Number("0") || root["renewable"] != false ||
		root["wrap_info"] != nil || root["auth"] != nil || (root["warnings"] != nil && (warnings == nil || len(warnings) != 0)) ||
		!openBaoEnrollmentMountType(root["mount_type"], mountType) {
		return nil
	}
	// OpenBao exposes some system response fields both inside data and at top level.
	for key, value := range root {
		switch key {
		case "data", "request_id", "lease_id", "lease_duration", "renewable", "wrap_info", "auth", "warnings", "mount_type":
		default:
			if duplicate, ok := data[key]; !ok || !reflect.DeepEqual(duplicate, value) {
				return nil
			}
		}
	}
	return data
}

func openBaoEnrollmentMountType(value any, exact string) bool {
	if exact != "" {
		return value == nil || value == exact
	}
	return value == nil || value == "system" || value == "token"
}

func matchesOpenBaoEnrollmentRole(data map[string]any, lease OpenBaoBindingEnrollmentLease) bool {
	const zero = json.Number("0")
	return fields(data, "name", "allowed_policies", "disallowed_policies", "allowed_policies_glob", "disallowed_policies_glob",
		"allowed_entity_aliases", "period", "token_period", "explicit_max_ttl", "token_explicit_max_ttl", "orphan", "path_suffix",
		"renewable", "token_type", "token_no_default_policy", "token_num_uses", "bound_cidrs", "token_bound_cidrs") &&
		data["name"] == lease.Role && nativeOpenBaoPolicy(data["allowed_policies"], lease.Policy) &&
		(nativeOpenBaoEmptyPolicies(data["disallowed_policies"]) || nativeOpenBaoPolicy(data["disallowed_policies"], "default")) &&
		nativeOpenBaoEmptyPolicies(data["allowed_policies_glob"]) && nativeOpenBaoEmptyPolicies(data["disallowed_policies_glob"]) &&
		nativeOpenBaoEmptyPolicies(data["allowed_entity_aliases"]) && nativeOpenBaoEmptyPolicies(data["bound_cidrs"]) &&
		nativeOpenBaoEmptyPolicies(data["token_bound_cidrs"]) && data["period"] == zero && data["token_period"] == zero &&
		data["explicit_max_ttl"] == zero && data["token_explicit_max_ttl"] == zero && data["path_suffix"] == "" &&
		data["orphan"] == true && data["renewable"] == false && data["token_type"] == "service" &&
		data["token_no_default_policy"] == true && data["token_num_uses"] == json.Number("1")
}

func matchesOpenBaoEnrollmentPolicy(data map[string]any, lease OpenBaoBindingEnrollmentLease) bool {
	policy, _ := data["policy"].(string)
	_, hasVersion := data["version"].(json.Number)
	_, hasCAS := data["cas_required"].(bool)
	if !fields(data, "name", "policy", "version", "cas_required", "modified", "expiration",
		"allow_wildcards_in_identity_templates", "allow_slashes_in_identity_templates") || data["name"] != lease.Policy || !hasVersion || !hasCAS ||
		data["allow_wildcards_in_identity_templates"] != false || data["allow_slashes_in_identity_templates"] != false {
		return false
	}
	if value, present := data["expiration"]; present {
		text, _ := value.(string)
		expiry, err := time.Parse(time.RFC3339Nano, text)
		if err != nil || expiry.Before(lease.ValidUntil) {
			return false
		}
	}
	return exactOpenBaoEnrollmentACL(policy, lease.Query.Claim.Target.Binding.Reference.Path)
}

func exactOpenBaoEnrollmentACL(policy, path string) bool {
	if strings.HasPrefix(strings.TrimSpace(policy), "{") {
		root := jsonObject([]byte(policy))
		paths, _ := root["path"].(map[string]any)
		grant, _ := paths[path].(map[string]any)
		return len(root) == 1 && len(paths) == 1 && len(grant) == 1 && nativeOpenBaoPolicy(grant["capabilities"], "create")
	}
	var syntax scanner.Scanner
	syntax.Init(strings.NewReader(policy))
	syntax.Mode = scanner.ScanIdents | scanner.ScanStrings | scanner.ScanComments | scanner.SkipComments
	syntax.Error = func(*scanner.Scanner, string) {}
	for _, want := range []string{"path", strconv.Quote(path), "{", "capabilities", "=", "[", `"create"`} {
		if syntax.Scan() == scanner.EOF || syntax.TokenText() != want {
			return false
		}
	}
	if syntax.Scan() == ',' {
		syntax.Scan()
	}
	return syntax.TokenText() == "]" && syntax.Scan() == '}' && syntax.Scan() == scanner.EOF && syntax.ErrorCount == 0
}

func matchesOpenBaoEnrollmentMount(data map[string]any, source OpenBaoAuditSource) bool {
	options, _ := data["options"].(map[string]any)
	config, _ := data["config"].(map[string]any)
	return data["accessor"] == source.MountAccessor && data["type"] == "kv" && options["version"] == "2" && config != nil &&
		nativeOpenBaoEmptyPolicies(config["audit_non_hmac_request_keys"]) && nativeOpenBaoEmptyPolicies(config["audit_non_hmac_response_keys"])
}
