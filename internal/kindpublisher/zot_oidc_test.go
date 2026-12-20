// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

type zotFixtureIssuer struct {
	*httptest.Server
	key *rsa.PrivateKey
}

func newZotFixtureIssuer(t *testing.T) zotFixtureIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encoding := base64.RawURLEncoding
	jwks := map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "fixture",
		"n": encoding.EncodeToString(key.N.Bytes()),
		"e": encoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}}}
	var issuer zotFixtureIssuer
	issuer.key = key
	issuer.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer.URL, "jwks_uri": issuer.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"response_types_supported":              []string{"id_token"},
				"subject_types_supported":               []string{"public"},
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jwks)
		default:
			http.NotFound(w, req)
		}
	}))
	issuer.StartTLS()
	t.Cleanup(issuer.Close)
	return issuer
}

func (issuer zotFixtureIssuer) token(t *testing.T, sa, audience string) string {
	t.Helper()
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]any{
		"iss": issuer.URL, "sub": "system:serviceaccount:" + applicationNamespace + ":" + sa, "aud": []string{audience},
		"iat": now, "nbf": now - 1, "exp": now + 180,
		"kubernetes.io": map[string]any{
			"namespace":      applicationNamespace,
			"serviceaccount": map[string]string{"name": sa, "uid": "da6c2597-ad81-4022-9505-d5e5edee061b"},
			"pod":            map[string]string{"name": "fixture", "uid": "456f31d8-6b86-4941-91e6-524b0f3b9915"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	encoding := base64.RawURLEncoding
	input := encoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"fixture"}`)) + "." + encoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, issuer.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + encoding.EncodeToString(signature)
}

// Use the same audiences, claim mapping, service and repository policy as the
// shipped Zot. Only the issuer endpoint and TLS roots come from the fixture.
func (issuer zotFixtureIssuer) configure(t *testing.T, host, issuerCAFile string, httpConfig map[string]any) {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/platform/zot/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var values struct {
		Zot struct {
			ConfigFiles map[string]string `yaml:"configFiles"`
		} `yaml:"zot"`
	}
	if err := yaml.Unmarshal(raw, &values); err != nil {
		t.Fatal(err)
	}
	var settings struct {
		HTTP struct {
			Auth struct {
				Bearer struct {
					Realm   string `json:"realm"`
					Service string `json:"service"`
					OIDC    []struct {
						Issuer                   string          `json:"issuer"`
						Audiences                []string        `json:"audiences"`
						CertificateAuthorityFile string          `json:"certificateAuthorityFile"`
						ClaimMapping             json.RawMessage `json:"claimMapping"`
					} `json:"oidc"`
				} `json:"bearer"`
			} `json:"auth"`
			AccessControl json.RawMessage `json:"accessControl"`
		} `json:"http"`
	}
	if err := json.Unmarshal([]byte(values.Zot.ConfigFiles["config.json"]), &settings); err != nil {
		t.Fatal(err)
	}
	bearer := &settings.HTTP.Auth.Bearer
	if len(bearer.OIDC) == 0 || bearer.Service != zotTokenService ||
		bearer.Realm != "https://"+destinationHost+zotTokenRealmPath || len(settings.HTTP.AccessControl) == 0 {
		t.Fatal("the shipped Zot publisher authentication profile changed")
	}
	bearer.Realm = "https://" + host + zotTokenRealmPath
	for i := range bearer.OIDC {
		bearer.OIDC[i].Issuer = issuer.URL
		bearer.OIDC[i].CertificateAuthorityFile = issuerCAFile
	}
	httpConfig["auth"] = settings.HTTP.Auth
	httpConfig["accessControl"] = settings.HTTP.AccessControl
}

func (issuer zotFixtureIssuer) caPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw})
}
