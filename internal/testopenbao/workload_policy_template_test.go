// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package testopenbao

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"testing"
	"time"
)

// Verify the native JWT role before depending on it for an application whose
// first Pod cannot log in until its ACL has been published.
func TestNativeWorkloadPolicyBeforeFirstLogin(t *testing.T) {
	binary := os.Getenv("IORI_OPENBAO_NATIVE_BINARY")
	if binary == "" {
		t.Skip("set IORI_OPENBAO_NATIVE_BINARY to run against isolated OpenBao 2.7.3")
	}
	bao := start(t, binary)
	const (
		issuer     = "https://kaname.fixture.test"
		audience   = "https://openbao.fixture.test/workload"
		mount      = "iori-workload"
		role       = "kaname"
		dataPath   = "iori/data/workload-config"
		key        = "soc0123456789abcdefg"
		policyBase = "iori-workload-v1-"
		keyClaim   = "kaname_sa_key_id"
		typeClaim  = "kaname_principal_type"
	)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}))
	bao.admin(http.MethodPost, "sys/mounts/iori", map[string]any{
		"type": "kv", "options": map[string]string{"version": "2"},
	})
	bao.admin(http.MethodPost, dataPath, map[string]any{"data": map[string]string{"mode": "fixture"}})
	bao.admin(http.MethodPost, "sys/auth/"+mount, map[string]any{
		"type": "jwt", "config": map[string]any{"case_sensitive_alias": true, "token_type": "service"},
	})
	auth := "auth/" + mount
	bao.admin(http.MethodPost, auth+"/config", map[string]any{
		"bound_issuer": issuer, "jwt_supported_algs": []string{"EdDSA"}, "jwt_validation_pubkeys": []string{publicPEM},
	})
	template := policyBase + "{{." + keyClaim + "}}"
	rolePath := auth + "/role/" + role
	bao.admin(http.MethodPost, rolePath, map[string]any{
		"role_type": "jwt", "user_claim": keyClaim, "bound_audiences": []string{audience},
		"bound_claims_type": "string", "bound_claims": map[string]string{typeClaim: "service_account"},
		"token_policies_template_claims": true, "token_policies": []string{template},
		"token_type": "service", "token_no_default_policy": true, "token_ttl": 10, "token_explicit_max_ttl": 10,
	})
	installed, _ := bao.admin(http.MethodGet, rolePath, nil)["data"].(map[string]any)
	policies, _ := installed["token_policies"].([]any)
	if installed["token_policies_template_claims"] != true || installed["user_claim"] != keyClaim ||
		installed["token_no_default_policy"] != true || len(policies) != 1 || policies[0] != template {
		t.Fatal("native JWT role did not retain the exact template")
	}

	policyPath := "sys/policies/acl/" + policyBase
	writer := bao.scopedToken("fixture-workload-allocator", policyRules(policyPath+"*", `"create", "update"`))
	writePolicy := func(path, policy string, cas int, want int) {
		t.Helper()
		status, _ := bao.call(http.MethodPost, path, writer, map[string]any{
			"policy": policy, "cas": cas, "cas_required": true,
		})
		if status != want {
			t.Fatalf("policy write HTTP %d, want %d", status, want)
		}
	}
	writePolicy(policyPath+key, policyRules(dataPath, `"read"`), -1, http.StatusNoContent)
	writePolicy("sys/policies/acl/fixture-human", policyRules(dataPath, `"read"`), -1, http.StatusForbidden)

	read := func(subjectType, keyID, tokenAudience string, want int) {
		t.Helper()
		now := time.Now().Unix()
		claims := map[string]any{"iss": issuer, "sub": "sva0123456789abcdefg", "aud": []string{tokenAudience},
			"iat": now - 1, "nbf": now - 1, "exp": now + 30, typeClaim: subjectType}
		if keyID != "" {
			claims[keyClaim] = keyID
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		b64 := base64.RawURLEncoding.EncodeToString
		input := b64([]byte(`{"alg":"EdDSA","typ":"JWT"}`)) + "." + b64(payload)
		bearer := input + "." + b64(ed25519.Sign(private, []byte(input)))
		headers := http.Header{}
		headers.Set("X-Vault-Inline-Auth-Path", auth+"/login")
		headers.Set("X-Vault-Inline-Auth-Parameter-JWT", b64([]byte(`{"key":"jwt","value":"`+bearer+`"}`)))
		headers.Set("X-Vault-Inline-Auth-Parameter-Role", b64([]byte(`{"key":"role","value":"`+role+`"}`)))
		status, reply := bao.callWithHeaders(http.MethodGet, dataPath+"?version=1", "", nil, headers)
		if status != want {
			t.Fatalf("inline read HTTP %d, want %d", status, want)
		}
		if want == http.StatusOK {
			data, _ := reply["data"].(map[string]any)
			values, _ := data["data"].(map[string]any)
			if reply["auth"] != nil || values["mode"] != "fixture" {
				t.Fatal("first inline read must return the published value without a token")
			}
		}
	}
	read("service_account", key, audience, http.StatusOK)
	read("service_account", "soc1123456789abcdefg", audience, http.StatusForbidden)
	read("service_account", key, "https://openbao.fixture.test/human", http.StatusBadRequest)
	read("user", key, audience, http.StatusBadRequest)
	read("service_account", "", audience, http.StatusBadRequest)
	writePolicy(policyPath+key, `{"path":{}}`, 1, http.StatusNoContent)
	read("service_account", key, audience, http.StatusForbidden)
}
