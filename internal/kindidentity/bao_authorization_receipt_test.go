// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"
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

func forbiddenVaultReceiptFixture(t *testing.T, user, name string) string {
	t.Helper()
	status := map[string]any{
		"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "Forbidden", "code": http.StatusForbidden,
		"message": fmt.Sprintf(`configmaps %q is forbidden: User %q cannot get resource "configmaps" in API group "" in the namespace "prt-iori"`, name, user),
		"details": map[string]string{"kind": "configmaps", "name": name},
	}
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type authorizationReceiptReply struct {
	code int
	body string
}

func authorizationReceiptHTTP(code int, raw string, req *http.Request) *http.Response {
	return &http.Response{StatusCode: code, Request: req, Body: io.NopCloser(strings.NewReader(raw)),
		Header: http.Header{"Content-Type": {"application/json"}}}
}

const receiptServiceAccountFixture = "system:serviceaccount:prt-openbao:openbao-authorization-controller"

func TestOpenBaoAuthorizationWaitsForBindingAndEnrollmentAcrossTokenRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		initial := authorizationReceiptFixture()
		pending := initial
		pending.Immutable = false
		pending.Data = map[string]string{"attempt": initial.Data["attempt"]}
		active, _ := json.Marshal(initial)
		claim, _ := json.Marshal(pending)
		forbidden := forbiddenVaultReceiptFixture(t, receiptServiceAccountFixture, vaultReceiptMap)

		calls, tokens := 0, 0
		const denied = 340
		api := kubernetesAPI{
			origin: url.URL{Scheme: "https", Host: "192.0.2.10:6443"},
			projectedToken: func() (string, error) {
				tokens++
				return fmt.Sprintf("projected-%d", tokens), nil
			},
			client: &http.Client{Transport: authorizationReceiptTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Path != vaultAuthorizationReceiptPath || req.Method != http.MethodGet ||
					req.URL.Host != "192.0.2.10:6443" || req.Header.Get("Authorization") != fmt.Sprintf("Bearer projected-%d", calls) {
					t.Fatalf("wrong receipt read or stale token at call %d", calls)
				}
				switch {
				case calls <= denied:
					return authorizationReceiptHTTP(http.StatusForbidden, forbidden, req), nil
				case calls == denied+1:
					return authorizationReceiptHTTP(http.StatusNotFound, "", req), nil
				case calls == denied+2:
					return authorizationReceiptHTTP(http.StatusOK, string(claim), req), nil
				default:
					return authorizationReceiptHTTP(http.StatusOK, string(active), req), nil
				}
			})},
		}
		start := time.Now()
		observed, err := api.waitForVaultEnrollment(t.Context(), true)
		if err != nil || observed.Metadata.UID != initial.Metadata.UID || !maps.Equal(observed.Data, initial.Data) ||
			calls != denied+3 || time.Since(start) != (denied+2)*vaultEnrollmentProbePeriod || time.Since(start) < 10*time.Minute {
			t.Fatalf("unexpected wait result: calls=%d, elapsed=%v, error=%v", calls, time.Since(start), err)
		}
	})
}

func TestOpenBaoAuthorizationWaitFailsClosed(t *testing.T) {
	forbidden := forbiddenVaultReceiptFixture(t, receiptServiceAccountFixture, vaultReceiptMap)
	pending := authorizationReceiptFixture()
	pending.Immutable = false
	pending.Data = map[string]string{"attempt": strings.Repeat("1", 32)}
	changed := authorizationReceiptFixture()
	changed.Metadata.UID = "bccbfb55-1295-4980-9fa3-38ffc31338dd"
	changed.Data["binding"] = vaultEnrollmentClaim(changed).Binding
	bad := authorizationReceiptFixture()
	bad.Immutable = false
	claim, _ := json.Marshal(pending)
	replacement, _ := json.Marshal(changed)
	badClaim, _ := json.Marshal(bad)

	for _, tc := range []struct {
		name    string
		replies []authorizationReceiptReply
		wait    bool
		expect  string
	}{
		{"wrong ServiceAccount", []authorizationReceiptReply{{403, forbiddenVaultReceiptFixture(t, "unrelated", vaultReceiptMap)}}, true, "HTTP 403"},
		{"wrong resource", []authorizationReceiptReply{{403, forbiddenVaultReceiptFixture(t, receiptServiceAccountFixture, "elsewhere")}}, true, "HTTP 403"},
		{"malformed denial", []authorizationReceiptReply{{403, strings.Replace(forbidden, `"reason":`, `"reason":"Other","reason":`, 1)}}, true, "HTTP 403"},
		{"failed authentication", []authorizationReceiptReply{{401, ""}}, true, "HTTP 401"},
		{"api unavailable", []authorizationReceiptReply{{503, ""}}, true, "HTTP 503"},
		{"legacy denial", []authorizationReceiptReply{{403, forbidden}}, false, "HTTP 403"},
		{"binding revoked", []authorizationReceiptReply{{404, ""}, {403, forbidden}}, true, "HTTP 403"},
		{"receipt replaced", []authorizationReceiptReply{{200, string(claim)}, {200, string(replacement)}}, true, "changed"},
		{"invalid claim", []authorizationReceiptReply{{200, string(badClaim)}}, true, "invalid pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				api := kubernetesAPI{
					origin: url.URL{Scheme: "https", Host: "192.0.2.10:6443"},
					client: &http.Client{Transport: authorizationReceiptTransport(func(req *http.Request) (*http.Response, error) {
						if calls >= len(tc.replies) {
							t.Fatal("retried a hard failure")
						}
						reply := tc.replies[calls]
						calls++
						return authorizationReceiptHTTP(reply.code, reply.body, req), nil
					})},
				}
				got, err := api.waitForVaultEnrollment(t.Context(), tc.wait)
				if err == nil || !strings.Contains(err.Error(), tc.expect) || got.Immutable || calls != len(tc.replies) {
					t.Fatalf("expected closed result after %d requests, got requests=%d error=%v", len(tc.replies), calls, err)
				}
			})
		})
	}
}

func TestOpenBaoAuthorizationWaitHonorsCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		forbidden := forbiddenVaultReceiptFixture(t, receiptServiceAccountFixture, vaultReceiptMap)
		ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
		defer cancel()
		calls := 0
		api := kubernetesAPI{origin: url.URL{Scheme: "https", Host: "192.0.2.10:6443"},
			client: &http.Client{Transport: authorizationReceiptTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				return authorizationReceiptHTTP(http.StatusForbidden, forbidden, req), nil
			})}}
		if _, err := api.waitForVaultEnrollment(ctx, true); !errors.Is(err, context.DeadlineExceeded) || calls != 4 {
			t.Fatalf("wait did not honor cancellation: %v (%d reads)", err, calls)
		}
	})
}

func TestOpenBaoAuthorizationDenialClassificationIsExact(t *testing.T) {
	forbidden := forbiddenVaultReceiptFixture(t, receiptServiceAccountFixture, vaultReceiptMap)
	api := kubernetesAPI{
		origin: url.URL{Scheme: "https", Host: "192.0.2.10:6443"},
		client: &http.Client{Transport: authorizationReceiptTransport(func(req *http.Request) (*http.Response, error) {
			return authorizationReceiptHTTP(http.StatusForbidden, forbidden, req), nil
		})},
	}
	for _, tc := range []struct {
		method, path string
		pending      bool
	}{
		{http.MethodGet, vaultAuthorizationReceiptPath, true},
		{http.MethodGet, "/api/v1/namespaces/prt-iori/configmaps/" + projectionPublicMap, false},
		{http.MethodPatch, vaultAuthorizationReceiptPath, false},
	} {
		err := api.request(t.Context(), tc.method, tc.path, nil, nil)
		if err == nil || errors.Is(err, errAuthorizationReceiptBindingPending) != tc.pending {
			t.Errorf("unexpected classification for %s %s: %v", tc.method, tc.path, err)
		}
	}
}
