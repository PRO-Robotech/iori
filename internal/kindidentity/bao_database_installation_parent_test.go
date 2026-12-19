// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

type platformEnrollmentAuditTransport func(*http.Request) (*http.Response, error)

func (f platformEnrollmentAuditTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestBaoDatabasePlatformEnrollmentIssuers(t *testing.T) {
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		t.Fatal(err)
	}
	roles := []DatabaseEnrollmentKubernetesRole{issuers.policy, issuers.binding}
	auditor := FoundationAuditor()
	const loginPath = "/v1/iori-databases/auth/k8s-kind/login"
	for _, scenario := range []struct {
		name, wantError string
		missingIssuer   bool
		missingPolicy   bool
		wrongAudience   bool
	}{
		{name: "verified"},
		{name: "missing issuer", missingIssuer: true, wantError: "HTTP 404"},
		{name: "missing ACL", missingPolicy: true, wantError: "policy differs"},
		{name: "wrong native audience", wrongAudience: true, wantError: "role differs"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			now := time.Now()
			credentials := databasePlatformCredentials{
				policyIssuer: databaseTokenTestJWT(t, now, issuers.policy.Audience, nil),
				roleIssuer:   databaseTokenTestJWT(t, now, issuers.binding.Audience, nil),
				expiresAt:    now.Add(10 * time.Second),
			}
			projected := map[string]string{
				issuers.policy.Name: credentials.policyIssuer, issuers.binding.Name: credentials.roleIssuer,
			}
			readbacks := make(map[string]map[string]any)
			var expectedReads []string
			for _, role := range roles {
				policyPath, rolePath := "/v1/"+role.PolicyPath, "/v1/"+role.RolePath
				expectedReads = append(expectedReads, policyPath, rolePath)
				var policy map[string]any
				if err := json.Unmarshal(role.PolicyBody, &policy); err != nil {
					t.Fatal(err)
				}
				policy["name"] = role.Name
				readbacks[policyPath] = policy
				audience := role.Audience
				if scenario.wrongAudience && role.Name == issuers.binding.Name {
					audience = issuers.policy.Audience
				}
				readbacks[rolePath] = (baoAuditTestRole{role.Name, auditor.ServiceAccount, auditor.Namespace,
					audience, DatabaseEnrollmentAuthorizationTTLSeconds}).data()
			}
			var logins []string
			readsByIssuer := map[string][]string{}
			transport := platformEnrollmentAuditTransport(func(r *http.Request) (*http.Response, error) {
				w := httptest.NewRecorder()
				token := r.Header.Get("X-Vault-Token")
				switch {
				case r.Method == http.MethodPost && r.URL.Path == loginPath && token == "":
					defer r.Body.Close()
					var body map[string]string
					if json.NewDecoder(r.Body).Decode(&body) != nil || projected[body["role"]] == "" ||
						body["jwt"] != projected[body["role"]] {
						t.Error("login did not use the exact projected issuer credential")
						w.WriteHeader(http.StatusForbidden)
						break
					}
					role := body["role"]
					logins = append(logins, role)
					if scenario.missingIssuer && role == issuers.binding.Name {
						w.WriteHeader(http.StatusNotFound)
						break
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
						"client_token": role, "token_type": FoundationTokenType, "entity_id": databaseTokenTestSAUID,
						"lease_duration": DatabaseEnrollmentAuthorizationTTLSeconds, "renewable": false,
						"policies": []string{role}, "token_policies": []string{role},
						"metadata": map[string]string{"role": role, "service_account_namespace": auditor.Namespace,
							"service_account_name": auditor.ServiceAccount, "service_account_uid": databaseTokenTestSAUID},
					}})
				case r.Method == http.MethodGet && projected[token] != "" && readbacks[r.URL.Path] != nil:
					readsByIssuer[token] = append(readsByIssuer[token], r.URL.Path)
					if scenario.missingPolicy && token == issuers.binding.Name && r.URL.Path == "/v1/"+issuers.binding.PolicyPath {
						w.WriteHeader(http.StatusNotFound)
						break
					}
					writeBaoAuditTestRole(w, readbacks[r.URL.Path])
				default:
					t.Errorf("unexpected OpenBao audit request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusForbidden)
				}
				return w.Result(), nil
			})
			bao := baoClient{origin: "https://openbao.fixture", http: &http.Client{Transport: transport}}
			err := bao.verifyDatabasePlatformEnrollment(t.Context(), credentials)
			if scenario.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), scenario.wantError) {
					t.Fatalf("unconfirmed installation authority reported ready: %v", err)
				}
				return
			}
			if err != nil || !slices.Equal(logins, []string{issuers.policy.Name, issuers.binding.Name}) {
				t.Fatalf("issuer login verification failed: %v", err)
			}
			for _, role := range roles {
				if !slices.Equal(readsByIssuer[role.Name], expectedReads) {
					t.Errorf("issuer %s did not read both ACLs and roles", role.Name)
				}
			}
		})
	}
}
