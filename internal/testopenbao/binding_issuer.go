// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testopenbao

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	bindingIssuerPolicy  = "fixture-binding-create-only"
	bindingIssuerRole    = "fixture-binding-one-use"
	bindingAuditDevice   = "fixture-binding-audit"
	bindingCredentialTTL = 30 * time.Second
)

var bindingAuditHash = regexp.MustCompile(`^hmac-sha256:[0-9a-f]{64}$`)

type BindingRouteCredential struct {
	Token, Path string
	ExpiresAt   time.Time
}

type BindingIssuerFixture struct {
	*Fixture
	MountAccessor                          string
	NamespaceID                            string
	ServerSPKISHA256                       [sha256.Size]byte
	Role, Policy, AuditDevice              string
	Create, Lookup, Audit                  BindingRouteCredential
	dataPath, auditFile, correlationHeader string
}

// OpenBindingIssuer starts the disposable TLS fixture with a real file audit
// device, empty KV v2 mount and role confined to the exact initial data path.
func OpenBindingIssuer(t *testing.T, mount, dataPath, correlationHeader string) *BindingIssuerFixture {
	return openBindingIssuer(t, mount, dataPath, correlationHeader, "", "", bindingIssuerRole, bindingIssuerPolicy)
}

// OpenScopedBindingIssuer creates the same one-use route in a real child
// namespace with an independently observed native ID and generation.
func OpenScopedBindingIssuer(t *testing.T, mount, dataPath, correlationHeader, namespace, generation, role string) *BindingIssuerFixture {
	return openBindingIssuer(t, mount, dataPath, correlationHeader, namespace, generation, role, role)
}

func openBindingIssuer(t *testing.T, mount, dataPath, correlationHeader, namespace, generation, roleName, policyName string) *BindingIssuerFixture {
	t.Helper()
	binary := os.Getenv("IORI_OPENBAO_NATIVE_BINARY")
	if binary == "" {
		t.Skip("set IORI_OPENBAO_NATIVE_BINARY to run against isolated OpenBao 2.7.3")
	}
	endpoint := vaultkv.Endpoint{Origin: "https://127.0.0.1", KVMount: mount, Namespace: namespace, AuthMode: vaultkv.AuthProtectedOAuth}
	ref := workloaddelivery.Reference{Path: dataPath, Version: "1"}
	if endpoint.Validate() != nil || !ref.Valid() || !strings.HasPrefix(dataPath, mount+"/data/") ||
		http.CanonicalHeaderKey(correlationHeader) != "X-Iori-Database-Effect-Request" {
		t.Fatal("native binding fixture requires an exact KV v2 data path and effect header")
	}
	dir := t.TempDir()
	file, config := filepath.Join(dir, "audit.jsonl"), filepath.Join(dir, "audit.hcl")
	const auditConfig = `audit "file" %q {
  options {
    file_path = %q
    log_raw = "false"
    hmac_accessor = "true"
  }
}
`
	if err := os.WriteFile(config, fmt.Appendf(nil, auditConfig, bindingAuditDevice, file), 0o600); err != nil {
		t.Fatal("could not write disposable audit configuration")
	}

	b := start(t, binary, "-config="+config)
	endpoint.Origin = b.origin
	b.Endpoint = endpoint
	pin := b.readBindingServerPin()
	namespaceID, prefix := "root", ""
	if namespace != "" {
		parent, child, ok := strings.Cut(namespace, "/")
		if !ok || parent == "" || child == "" || strings.Contains(child, "/") || generation == "" {
			t.Fatal("the scoped native fixture requires one child namespace and generation")
		}
		b.admin(http.MethodPost, "sys/namespaces/"+parent, map[string]any{})
		namespacePath := parent + "/sys/namespaces/" + child
		b.admin(http.MethodPost, namespacePath, map[string]any{"custom_metadata": map[string]string{"iori_database_generation": generation}})
		namespaceID = b.requireString(b.admin(http.MethodGet, namespacePath, nil), "data", "id")
		prefix = namespace + "/"
	}
	b.admin(http.MethodPost, prefix+"sys/mounts/"+mount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	b.admin(http.MethodPost, prefix+mount+"/config", map[string]bool{"cas_required": true})
	mounts, _ := b.admin(http.MethodGet, prefix+"sys/mounts", nil)["data"].(map[string]any)
	mountInfo, _ := mounts[mount+"/"].(map[string]any)
	mountAccessor, _ := mountInfo["accessor"].(string)
	if mountAccessor == "" || mountInfo["type"] != "kv" {
		t.Fatal("native KV v2 accessor unavailable")
	}
	b.admin(http.MethodPost, "sys/config/auditing/request-headers/"+strings.ToLower(correlationHeader), map[string]bool{"hmac": true})
	acl := policyRules(dataPath, `"create"`)
	b.admin(http.MethodPost, prefix+"sys/policies/acl/"+policyName, map[string]string{"policy": acl})
	rolePath := prefix + "auth/token/roles/" + roleName
	b.admin(http.MethodPost, rolePath, map[string]any{
		"allowed_policies": []string{policyName}, "disallowed_policies": []string{"default"},
		"orphan": true, "renewable": false, "token_type": "service", "token_num_uses": 1, "token_no_default_policy": true,
	})
	role, _ := b.admin(http.MethodGet, rolePath, nil)["data"].(map[string]any)
	policies, _ := role["allowed_policies"].([]any)
	if len(policies) != 1 || policies[0] != policyName || role["orphan"] != true || role["renewable"] != false ||
		role["token_type"] != "service" || role["token_no_default_policy"] != true || role["token_num_uses"] != float64(1) ||
		role["token_explicit_max_ttl"] != float64(0) {
		t.Fatal("native role does not retain the exact one-use service token enrollment")
	}
	f := &BindingIssuerFixture{
		Fixture: b, MountAccessor: mountAccessor, NamespaceID: namespaceID, ServerSPKISHA256: pin,
		Role: roleName, Policy: policyName, AuditDevice: bindingAuditDevice,
		dataPath: dataPath, auditFile: file, correlationHeader: correlationHeader,
		Create: b.bindingRouteCredentialForNamespace(prefix, "fixture-issuer-create", "auth/token/create/"+roleName),
		Lookup: b.bindingRouteCredentialForNamespace(prefix, "fixture-issuer-lookup", "auth/token/lookup-accessor"),
		Audit:  b.bindingRouteCredential("fixture-issuer-audit", "sys/audit-hash/"+bindingAuditDevice),
	}
	if f.Create.Token == f.Lookup.Token || f.Create.Token == f.Audit.Token || f.Lookup.Token == f.Audit.Token {
		t.Fatal("native owner routes did not receive three distinct credentials")
	}
	for _, credential := range []BindingRouteCredential{f.Create, f.Lookup, f.Audit} {
		want := map[string]string{f.Create.Path: "deny", f.Lookup.Path: "deny", f.Audit.Path: "deny", dataPath: "deny"}
		want[credential.Path] = "update"
		credentialPrefix := prefix
		if credential == f.Audit {
			credentialPrefix = ""
		}
		f.checkCapabilitiesForNamespace(credentialPrefix, credential.Token, want)
	}
	return f
}

func (b *Fixture) readBindingServerPin() [sha256.Size]byte {
	b.t.Helper()
	request, err := http.NewRequestWithContext(b.t.Context(), http.MethodGet, b.origin+"/v1/sys/health", nil)
	if err != nil {
		b.t.Fatal("could not construct disposable OpenBao health request")
	}
	response, err := b.adminClient.Do(request)
	if err != nil {
		b.t.Fatal("could not confirm disposable OpenBao TLS identity")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.TLS == nil ||
		len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
		b.t.Fatal("disposable OpenBao did not present a verified server key")
	}
	return sha256.Sum256(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
}

func (b *Fixture) bindingRouteCredential(name, path string) BindingRouteCredential {
	return b.bindingRouteCredentialForNamespace("", name, path)
}

func (b *Fixture) bindingRouteCredentialForNamespace(prefix, name, path string) BindingRouteCredential {
	b.t.Helper()
	b.admin(http.MethodPost, prefix+"sys/policies/acl/"+name, map[string]string{"policy": policyRules(path, `"update"`)})
	started := time.Now()
	response := b.admin(http.MethodPost, prefix+"auth/token/create", map[string]any{
		"policies": []string{name}, "no_default_policy": true, "ttl": bindingCredentialTTL.String(), "renewable": false,
	})
	auth, _ := response["auth"].(map[string]any)
	if auth["lease_duration"] != float64(bindingCredentialTTL/time.Second) || auth["num_uses"] != float64(0) {
		b.t.Fatal("native owner route credential did not receive the expected short lifetime")
	}
	return BindingRouteCredential{Token: b.requireString(response, "auth", "client_token"), Path: path, ExpiresAt: started.Add(bindingCredentialTTL)}
}

// AuditHash obtains the active device's native HMAC using the isolated setup
// authority, independently of the credential exercised by the issuer.
func (b *BindingIssuerFixture) AuditHash(input string) string {
	b.t.Helper()
	value := b.requireString(b.admin(http.MethodPost, "sys/audit-hash/"+b.AuditDevice, map[string]string{"input": input}), "data", "hash")
	if !bindingAuditHash.MatchString(value) {
		b.t.Fatal("native audit device returned an invalid HMAC")
	}
	return value
}

// ConfirmScope reads the native namespace, mount and exact role and ACL. Tests
// use this as the independent enrollment authority for a scoped binding.
func (b *BindingIssuerFixture) ConfirmScope(generation string) bool {
	b.t.Helper()
	namespace := b.Endpoint.Namespace
	parent, child, ok := strings.Cut(namespace, "/")
	if !ok {
		return false
	}
	metadata, _ := b.admin(http.MethodGet, parent+"/sys/namespaces/"+child, nil)["data"].(map[string]any)
	labels, _ := metadata["custom_metadata"].(map[string]any)
	mount, _ := b.admin(http.MethodGet, namespace+"/sys/mounts/"+b.Endpoint.KVMount, nil)["data"].(map[string]any)
	policy, _ := b.admin(http.MethodGet, namespace+"/sys/policies/acl/"+b.Policy, nil)["data"].(map[string]any)
	role, _ := b.admin(http.MethodGet, namespace+"/auth/token/roles/"+b.Role, nil)["data"].(map[string]any)
	allowed, _ := role["allowed_policies"].([]any)
	return metadata["path"] == namespace+"/" && metadata["id"] == b.NamespaceID && metadata["locked"] == false &&
		metadata["tainted"] == false && labels["iori_database_generation"] == generation && mount["accessor"] == b.MountAccessor &&
		policy["policy"] == policyRules(b.dataPath, `"create"`) && len(allowed) == 1 && allowed[0] == b.Policy &&
		role["orphan"] == true && role["renewable"] == false && role["token_type"] == "service" &&
		role["token_no_default_policy"] == true && role["token_num_uses"] == float64(1)
}

func (b *BindingIssuerFixture) checkCapabilities(token string, want map[string]string) {
	b.checkCapabilitiesForNamespace("", token, want)
}

func (b *BindingIssuerFixture) checkCapabilitiesForNamespace(prefix, token string, want map[string]string) {
	b.t.Helper()
	paths := make([]string, 0, len(want))
	for path := range want {
		paths = append(paths, path)
	}
	reply := b.admin(http.MethodPost, prefix+"sys/capabilities", map[string]any{"token": token, "paths": paths})
	data, _ := reply["data"].(map[string]any)
	for path, capability := range want {
		row, _ := data[path].([]any)
		if len(row) != 1 || row[0] != capability {
			b.t.Fatalf("native credential capability did not match %q", capability)
		}
	}
}

// CheckSingleWrite uses the issued token once, then proves revocation and
// reads back version one under the independent fixture administrator.
func (b *BindingIssuerFixture) CheckSingleWrite(token, correlation, accessorHMAC, correlationHMAC string, values map[string]string) {
	b.t.Helper()
	b.checkCapabilities(token, map[string]string{
		b.dataPath: "create", b.dataPath + "-adjacent": "deny", b.Create.Path: "deny",
		b.Lookup.Path: "deny", b.Audit.Path: "deny", "auth/token/lookup-self": "deny",
	})
	body := map[string]any{"options": map[string]int{"cas": 0}, "data": values}
	headers := http.Header{http.CanonicalHeaderKey(b.correlationHeader): {correlation}}
	status, response := b.callWithHeaders(http.MethodPost, b.dataPath, token, body, headers)
	data, _ := response["data"].(map[string]any)
	requestID, _ := response["request_id"].(string)
	if status != http.StatusOK || data["version"] != float64(1) || requestID == "" {
		b.t.Fatalf("native one-use CAS0 did not create version one: HTTP %d", status)
	}
	if status, _ := b.callWithHeaders(http.MethodPost, b.dataPath, token, body, headers); status != http.StatusForbidden {
		b.t.Fatalf("native token allowed a second request: HTTP %d", status)
	}
	b.ConfirmWrite(requestID, token, correlation, accessorHMAC, correlationHMAC, values)
}

// ConfirmWrite independently reads the actual native version and the audited
// request pair after the application broker has used the one-use token.
func (b *BindingIssuerFixture) ConfirmWrite(requestID, token, correlation, accessorHMAC, correlationHMAC string, values map[string]string) time.Time {
	b.t.Helper()
	prefix := ""
	if b.Endpoint.Namespace != "" {
		prefix = b.Endpoint.Namespace + "/"
	}
	b.waitForRevocation(prefix, token)
	actual, _ := b.admin(http.MethodGet, prefix+b.dataPath, nil)["data"].(map[string]any)
	metadata, _ := actual["metadata"].(map[string]any)
	content, _ := actual["data"].(map[string]any)
	if metadata["version"] != float64(1) || len(content) != len(values) {
		b.t.Fatal("independent native read-back did not confirm exact version one")
	}
	for key, value := range values {
		if content[key] != value {
			b.t.Fatal("independent native read-back changed the written content")
		}
	}
	return b.checkWriteAudit(requestID, token, correlation, accessorHMAC, correlationHMAC, values)
}

// The second write must already have failed with 403. In OpenBao 2.7.3
// UseToken marks the last use as -1 and LazyRevoke removes the record
// asynchronously. Privileged lookup can briefly see that pending record.
func (b *BindingIssuerFixture) waitForRevocation(prefix, token string) {
	b.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		status, reply := b.call(http.MethodPost, prefix+"auth/token/lookup", b.root, map[string]string{"token": token})
		if status == http.StatusForbidden {
			return
		}
		if !revocationPending(status, reply) {
			b.t.Fatalf("expected a revoked or pending native token after one use: HTTP %d", status)
		}
		if time.Now().After(deadline) {
			b.t.Fatal("OpenBao did not remove the spent token within two seconds")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func revocationPending(status int, reply map[string]any) bool {
	data, _ := reply["data"].(map[string]any)
	return status == http.StatusOK && data["num_uses"] == float64(-1)
}

func (b *BindingIssuerFixture) checkWriteAudit(requestID, token, correlation, accessorHMAC, correlationHMAC string, values map[string]string) time.Time {
	b.t.Helper()
	const limit = 512 << 10
	file, err := os.Open(b.auditFile)
	if err != nil {
		b.t.Fatal("native audit file unavailable")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	defer clear(raw)
	if err != nil || len(raw) > limit || bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(correlation)) {
		b.t.Fatal("native audit evidence exceeded its bound or exposed a raw credential or header")
	}
	for _, value := range values {
		if bytes.Contains(raw, []byte(value)) {
			b.t.Fatal("native audit evidence exposed a raw KV value")
		}
	}
	var requests, responses int
	var requested time.Time
	for line := range bytes.SplitSeq(bytes.TrimSpace(raw), []byte("\n")) {
		var event struct {
			Type    string    `json:"type"`
			Time    time.Time `json:"time"`
			Request struct {
				ID            string              `json:"id"`
				Path          string              `json:"path"`
				MountAccessor string              `json:"mount_accessor"`
				AccessorHash  string              `json:"client_token_accessor"`
				Headers       map[string][]string `json:"headers"`
			} `json:"request"`
			Response json.RawMessage `json:"response"`
		}
		if err := json.Unmarshal(line, &event); err != nil {
			b.t.Fatal("invalid native file audit frame")
		}
		if event.Request.ID != requestID {
			continue
		}
		var correlated []string
		for name, items := range event.Request.Headers {
			if strings.EqualFold(name, b.correlationHeader) {
				correlated = append(correlated, items...)
			}
		}
		if event.Request.Path != b.dataPath || event.Request.MountAccessor != b.MountAccessor ||
			event.Request.AccessorHash != accessorHMAC || len(correlated) != 1 || correlated[0] != correlationHMAC {
			b.t.Fatal("native audit frame did not match the issued accessor and request HMACs")
		}
		switch event.Type {
		case "request":
			requests++
			requested = event.Time
		case "response":
			responses++
			var result struct {
				Data struct {
					Version int `json:"version"`
				} `json:"data"`
			}
			if json.Unmarshal(event.Response, &result) != nil || result.Data.Version != 1 {
				b.t.Fatal("native audit return did not record version one")
			}
		default:
			b.t.Fatal("unexpected native audit frame kind")
		}
	}
	if requests != 1 || responses != 1 || requested.IsZero() {
		b.t.Fatal("native audit did not contain one exact CAS0 request and response")
	}
	return requested
}
