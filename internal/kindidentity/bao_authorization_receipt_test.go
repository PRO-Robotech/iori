// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type authorizationReceiptTransport func(*http.Request) (*http.Response, error)

func (transport authorizationReceiptTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func authorizationReceiptFixture() publishedConfigMap {
	const prefix = "iori.pro-robotech.io/"
	cm := publishedConfigMap{APIVersion: "v1", Kind: "ConfigMap", Immutable: true,
		Metadata: configMetadata{Name: vaultReceiptMap, Namespace: "prt-iori",
			UID: "a2e25a50-2559-4698-83ac-353e0ee60c19", ResourceVersion: "103",
			Labels: map[string]string{"app.kubernetes.io/managed-by": "Helm", prefix + "installation-id": platformInstallationID},
			Annotations: map[string]string{
				"helm.sh/resource-policy": "keep", "meta.helm.sh/release-name": "iori", "meta.helm.sh/release-namespace": "prt-iori",
				prefix + "portal-client-name": vaultPortalClient, prefix + "kaname-issuer": platformLoginIssuer,
				prefix + "kaname-audience": platformLoginOrigin, prefix + "portal-oauth-callback": vaultPortalCallback,
				prefix + "portal-enrollment-purpose": "vault",
			}},
		Data: map[string]string{"attempt": strings.Repeat("1", 32),
			"client-id": readbackClient, "resource-id": "ic-0123456789abcdefg"},
	}
	cm.Data["binding"] = vaultEnrollmentClaim(cm).Binding
	return cm
}

func authorizationReceiptHTTP(code int, raw string, req *http.Request) *http.Response {
	return &http.Response{StatusCode: code, Request: req, Body: io.NopCloser(strings.NewReader(raw)),
		Header: http.Header{"Content-Type": {"application/json"}}}
}

func TestOpenBaoAuthorizationReadsOnlySealedVaultEnrollment(t *testing.T) {
	for _, mutate := range []func(*publishedConfigMap){
		nil,
		func(v *publishedConfigMap) { v.Immutable = false },
		func(v *publishedConfigMap) { v.Metadata.UID += "-replaced" },
		func(v *publishedConfigMap) { v.Metadata.Annotations["meta.helm.sh/release-name"] = "foreign" },
		func(v *publishedConfigMap) { v.Data["unexpected"] = "outside the public profile" },
	} {
		cm := authorizationReceiptFixture()
		if mutate != nil {
			mutate(&cm)
		}
		calls := 0
		api := kubernetesAPI{
			origin: url.URL{Scheme: "https", Host: "192.0.2.10:6443"}, token: "projected",
			client: &http.Client{Transport: authorizationReceiptTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodGet || req.URL.Path != vaultAuthorizationReceiptPath ||
					req.URL.Host != "192.0.2.10:6443" || req.Header.Get("Authorization") != "Bearer projected" {
					t.Fatal("unexpected OAuth receipt request")
				}
				raw, _ := json.Marshal(cm)
				return authorizationReceiptHTTP(http.StatusOK, string(raw), req), nil
			})},
		}
		got, err := api.readVaultEnrollment(t.Context())
		if calls != 1 || (mutate == nil && (err != nil || !maps.Equal(cm.Data, got.Data))) ||
			(mutate != nil && (err == nil || got.Immutable)) {
			t.Fatalf("wrong receipt result after %d exact reads: %v", calls, err)
		}
	}
}
