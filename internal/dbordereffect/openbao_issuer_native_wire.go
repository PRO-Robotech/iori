// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"
)

type nativeOpenBaoCreateRequest struct {
	Policies        []string `json:"policies"`
	TTL             string   `json:"ttl"`
	ExplicitMaxTTL  string   `json:"explicit_max_ttl"`
	Type            string   `json:"type"`
	NumUses         int      `json:"num_uses"`
	Renewable       bool     `json:"renewable"`
	NoDefaultPolicy bool     `json:"no_default_policy"`
}

func nativeOpenBaoCreateBody(policy string, ttl time.Duration) nativeOpenBaoCreateRequest {
	return nativeOpenBaoCreateRequest{Policies: []string{policy}, TTL: ttl.String(), ExplicitMaxTTL: ttl.String(),
		Type: "service", NumUses: 1, Renewable: false, NoDefaultPolicy: true}
}

type nativeOpenBaoScalarCreateRequest struct {
	Policies        string `json:"policies"`
	TTL             string `json:"ttl"`
	ExplicitMaxTTL  string `json:"explicit_max_ttl"`
	Type            string `json:"type"`
	NumUses         string `json:"num_uses"`
	Renewable       string `json:"renewable"`
	NoDefaultPolicy string `json:"no_default_policy"`
}

func nativeOpenBaoScalarCreateBody(policy string, ttl time.Duration) nativeOpenBaoScalarCreateRequest {
	return nativeOpenBaoScalarCreateRequest{Policies: policy, TTL: ttl.String(), ExplicitMaxTTL: ttl.String(),
		Type: "service", NumUses: "1", Renewable: "false", NoDefaultPolicy: "true"}
}

type nativeOpenBaoAccessorBody struct {
	Accessor string `json:"accessor"`
}

type nativeOpenBaoAuditBody struct {
	Input string `json:"input"`
}

func (i *OpenBaoBindingNativeIssuer) postNative(ctx context.Context, credential OpenBaoBindingNativeRequestCredential, value any) map[string]any {
	if ctx.Err() != nil || !time.Now().Before(credential.ExpiresAt) {
		return nil
	}
	ctx, cancel := context.WithDeadline(ctx, credential.ExpiresAt)
	defer cancel()
	body, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	defer clear(body)
	endpoint := i.origin
	endpoint.Path = "/v1/" + credential.Path
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil
	}
	request.GetBody = nil
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	request.Header.Set("X-Vault-Token", credential.Token)
	if credential.Namespace != "" {
		request.Header.Set("X-Vault-Namespace", credential.Namespace)
	}
	response, err := i.client.Do(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.ContentLength > maxOpenBaoBindingResponse {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOpenBaoBindingResponse+1))
	defer clear(raw)
	if err != nil || len(raw) > maxOpenBaoBindingResponse || ctx.Err() != nil {
		return nil
	}
	root := jsonObject(raw)
	id, _ := root["request_id"].(string)
	warnings, _ := root["warnings"].([]any)
	if !fields(root, "request_id", "lease_id", "lease_duration", "renewable", "data", "warnings", "wrap_info", "auth", "mount_type", "hash") ||
		!openBaoRequestID.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" ||
		root["lease_id"] != "" || root["lease_duration"] != json.Number("0") || root["renewable"] != false ||
		root["wrap_info"] != nil || (root["warnings"] != nil && (warnings == nil || len(warnings) != 0)) {
		return nil
	}
	return root
}

func nativeOpenBaoCreated(root map[string]any, policy string, requestedTTL time.Duration) (string, string, time.Duration) {
	auth, _ := root["auth"].(map[string]any)
	token, _ := auth["client_token"].(string)
	accessor, _ := auth["accessor"].(string)
	ttl, ok := nativeOpenBaoDuration(auth["lease_duration"])
	if !ok || ttl <= 0 || ttl > requestedTTL || root["data"] != nil || root["hash"] != nil ||
		(root["mount_type"] != nil && root["mount_type"] != "token") ||
		!fields(auth, "client_token", "accessor", "policies", "token_policies", "identity_policies", "metadata", "lease_duration",
			"renewable", "entity_id", "token_type", "orphan", "num_uses", "mfa_requirement") ||
		len(token) > maxOpenBaoBindingToken || !openBaoBindingToken.MatchString(token) || token == accessor ||
		len(accessor) > 128 || !openBaoBindingToken.MatchString(accessor) ||
		auth["token_type"] != "service" || auth["num_uses"] != json.Number("1") || auth["renewable"] != false ||
		auth["orphan"] != true || auth["entity_id"] != "" || auth["metadata"] != nil || auth["mfa_requirement"] != nil ||
		!nativeOpenBaoPolicy(auth["policies"], policy) || !nativeOpenBaoPolicy(auth["token_policies"], policy) ||
		!nativeOpenBaoEmptyPolicies(auth["identity_policies"]) {
		return "", "", 0
	}
	return token, accessor, ttl
}

func nativeOpenBaoLookupResult(root map[string]any, accessor string, enrollment OpenBaoBindingNativeEnrollment, path string,
	actualTTL, requestedTTL time.Duration,
) (time.Time, time.Time) {
	data, _ := root["data"].(map[string]any)
	creationTTL, creationOK := nativeOpenBaoDuration(data["creation_ttl"])
	explicitTTL, explicitOK := nativeOpenBaoDuration(data["explicit_max_ttl"])
	remaining, remainingOK := nativeOpenBaoDuration(data["ttl"])
	issueText, _ := data["issue_time"].(string)
	expireText, _ := data["expire_time"].(string)
	issue, issueErr := time.Parse(time.RFC3339Nano, issueText)
	expires, expiryErr := time.Parse(time.RFC3339Nano, expireText)
	if !creationOK || creationTTL != actualTTL || !explicitOK || explicitTTL < actualTTL || explicitTTL > requestedTTL ||
		!remainingOK || remaining > actualTTL || issueErr != nil || expiryErr != nil || !issue.Before(expires) || expires.After(issue.Add(actualTTL)) ||
		root["auth"] != nil || root["hash"] != nil || (root["mount_type"] != nil && root["mount_type"] != "token") ||
		!fields(data, "id", "accessor", "policies", "path", "meta", "display_name", "num_uses", "orphan", "creation_time",
			"creation_ttl", "expire_time", "ttl", "explicit_max_ttl", "entity_id", "type", "role", "period", "bound_cidrs",
			"namespace_path", "last_renewal_time", "last_renewal", "renewable", "issue_time", "identity_policies", "external_namespace_policies") ||
		data["id"] != "" || data["accessor"] != accessor || data["path"] != path || data["role"] != enrollment.Role ||
		data["num_uses"] != json.Number("1") || data["orphan"] != true || data["renewable"] != false || data["type"] != "service" ||
		data["entity_id"] != "" || data["meta"] != nil || data["last_renewal_time"] != nil || data["last_renewal"] != nil ||
		(data["period"] != nil && data["period"] != json.Number("0")) ||
		!openBaoAuditNamespacePath(data["namespace_path"], enrollment.Query.Source.Vault.Namespace) ||
		!nativeOpenBaoPolicy(data["policies"], enrollment.Policy) || !nativeOpenBaoEmptyPolicies(data["identity_policies"]) ||
		data["external_namespace_policies"] != nil {
		return time.Time{}, time.Time{}
	}
	return issue, expires
}

func nativeOpenBaoDuration(value any) (time.Duration, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	seconds, err := number.Int64()
	if err != nil || seconds < 0 || seconds > int64(maxOpenBaoBindingTTL/time.Second) {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

func nativeOpenBaoPolicy(value any, policy string) bool {
	policies, _ := value.([]any)
	return len(policies) == 1 && policies[0] == policy
}

func nativeOpenBaoEmptyPolicies(value any) bool {
	policies, ok := value.([]any)
	return value == nil || (ok && len(policies) == 0)
}

func (i *OpenBaoBindingNativeIssuer) hashNative(ctx context.Context, credential OpenBaoBindingNativeRequestCredential, input string) string {
	root := i.postNative(ctx, credential, nativeOpenBaoAuditBody{Input: input})
	data, _ := root["data"].(map[string]any)
	hash, _ := data["hash"].(string)
	// OpenBao also projects the same data at top level for this endpoint.
	if root["auth"] != nil || (root["mount_type"] != nil && root["mount_type"] != "system") ||
		!fields(data, "hash") || (root["hash"] != nil && root["hash"] != hash) || !auditHMAC(hash) {
		return ""
	}
	return hash
}
