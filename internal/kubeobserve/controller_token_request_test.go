// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestControllerTokenIssuerBindsEveryAssertionToItsOwnPod(t *testing.T) {
	const (
		namespace = "prt-platform"
		account   = "controller"
		pod       = "controller-pod"
		podUID    = "12345678-abcd-4234-abcd-123456789abc"
		issuer    = "https://kubernetes.example.test"
		audience  = "https://iam.example.test"
		bearer    = "projected-native-kubernetes-credential"
	)
	for _, mode := range []string{"exact", "signature clock advanced", "other Pod", "extra audience", "unbound response", "duplicate status", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			issued := time.Now().UTC().Truncate(time.Second)
			expires := issued.Add(600 * time.Second)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				var request controllerTokenRequest
				if req.Method != http.MethodPost || req.URL.Path != "/api/v1/namespaces/"+namespace+"/serviceaccounts/"+account+"/token" ||
					req.Header.Get("Authorization") != "Bearer "+bearer || json.NewDecoder(req.Body).Decode(&request) != nil ||
					request.APIVersion != "authentication.k8s.io/v1" || request.Kind != "TokenRequest" ||
					request.Spec.ExpirationSeconds != 600 || !slices.Equal(request.Spec.Audiences, []string{audience}) ||
					request.Spec.BoundObjectRef != (controllerTokenBind{APIVersion: "v1", Kind: "Pod", Name: pod, UID: podUID}) {
					t.Error("request did not use the exact Pod, ServiceAccount, audience and API")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if mode == "redirect" {
					w.Header().Set("Location", "/unexpected")
					w.WriteHeader(http.StatusTemporaryRedirect)
					return
				}
				claimsUID, audiences := podUID, []string{audience}
				claimTime := issued
				switch mode {
				case "signature clock advanced":
					claimTime = issued.Add(time.Second)
				case "other Pod":
					claimsUID = "12345678-abcd-4234-abcd-123456789abd"
				case "extra audience":
					audiences = append(audiences, "https://unrelated.example.test")
				case "unbound response":
					request.Spec.BoundObjectRef = controllerTokenBind{}
				}
				rawClaims, _ := json.Marshal(map[string]any{
					"iss": issuer, "sub": "system:serviceaccount:" + namespace + ":" + account,
					"aud": audiences, "jti": "afd18593-0cd8-4d87-9904-bed772eb8077", "iat": claimTime.Unix(), "exp": claimTime.Add(600 * time.Second).Unix(),
					"kubernetes.io": map[string]any{
						"namespace": namespace, "pod": map[string]string{"name": pod, "uid": claimsUID},
						"serviceaccount": map[string]string{"name": account, "uid": "service-account-uid"},
					},
				})
				token := "e30." + base64.RawURLEncoding.EncodeToString(rawClaims) + ".c2ln"
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				status := map[string]any{"token": token, "expirationTimestamp": expires}
				if mode == "duplicate status" {
					result, _ := json.Marshal(request)
					wireStatus, _ := json.Marshal(status)
					_, _ = fmt.Fprintf(w, `%s,"status":{},"status":%s}`, result[:len(result)-1], wireStatus)
					return
				}
				_ = json.NewEncoder(w).Encode(struct {
					controllerTokenRequest
					Status map[string]any `json:"status"`
				}{request, status})
			}))
			defer server.Close()

			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			client, err := NewControllerTokenIssuer(ControllerTokenRequestConfig{
				Config: Config{Origin: server.URL, RootCAs: roots, Namespace: namespace, Timeout: time.Second,
					Credentials: func(context.Context) (string, error) { return bearer, nil }},
				ServiceAccount: account, PodName: pod, PodUID: podUID, Issuer: issuer, Audience: audience,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			assertion, err := client.Issue(t.Context())
			defer clear(assertion)
			if mode == "exact" || mode == "signature clock advanced" {
				if err != nil || len(assertion) == 0 {
					t.Fatalf("exact token response rejected: %v", err)
				}
				return
			}
			if len(assertion) != 0 || err == nil || strings.Contains(err.Error(), bearer) {
				t.Fatal("invalid assertion escaped its binding or error leaked a credential")
			}
		})
	}
}
