// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

func TestRegistrationRecoveryGatewaySeparatesReadAndClaim(t *testing.T) {
	const path = "/iori/v1/reservations/" + routeTestIoriOp + ":recoverRegistration"
	const read = `{"recoveryProfile":"fixture"}`
	const claim = `{"recoveryProfile":"fixture","claimWorkload":true}`
	const registration = "Bearer registration-jwt"
	const key = "fixture-journal-key"
	const challenge = `Bearer error="insufficient_user_authentication", acr_values="2"`

	type forwardedRequest struct {
		backend                       Backend
		path, body, registration, key string
	}
	forwarded := make(chan forwardedRequest, 1)
	upstreams := proxyUpstreams(t, func(backend Backend, w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		forwarded <- forwardedRequest{backend, r.URL.RequestURI(), string(raw), r.Header.Get(wirejson.RegistrationAuthorizationHeader), r.Header.Get(idempotencyHeader)}
		w.WriteHeader(http.StatusNoContent)
	})
	primary, secondary := policyUser(), policyUser()
	primary.actor.AccountID = "fixture-account"
	secondary.actor.AccountID = primary.actor.AccountID
	secondary.actor.ClientID, secondary.actor.DirectAudience = "registration-cli", "https://kaname.invalid"
	original := secondary.actor
	policy := &Policy{primary: primary, catalog: secondary}
	g := testGateway(t, routeTestHosts, upstreams, policy.Authorize)

	for _, tc := range []struct {
		name, body, registration, key string
		level, status                 int
		modify                        func(*http.Request)
		stepUp                        bool
		mutateSecondary               func(*policyAuthority)
	}{
		{name: "ACR1 reservation read", body: read, level: 1, status: 204},
		{name: "explicit false read", body: `{"claimWorkload":false}`, level: 1, status: 204},
		{name: "ACR2 claim", body: claim, registration: registration, key: key, level: 2, status: 204},
		{name: "ACR1 claim", body: claim, registration: registration, key: key, level: 1, status: 401, stepUp: true},
		{name: "ACR1 registration token", body: claim, registration: registration, key: key, level: 2, status: 401, mutateSecondary: func(a *policyAuthority) {
			a.actor.Level = 1
		}},
		{name: "untrusted registration token", body: claim, registration: registration, key: key, level: 2, status: 401, mutateSecondary: func(a *policyAuthority) {
			a.authError = access.ErrUnauthenticated
		}},
		{name: "different registration subject", body: claim, registration: registration, key: key, level: 2, status: 401, mutateSecondary: func(a *policyAuthority) {
			a.actor.SubjectID = "user:foreign"
		}},
		{name: "different registration account", body: claim, registration: registration, key: key, level: 2, status: 404, mutateSecondary: func(a *policyAuthority) {
			a.actor.AccountID = "wrong-account"
		}},
		{name: "registration reuses primary client", body: claim, registration: registration, key: key, level: 2, status: 401, mutateSecondary: func(a *policyAuthority) {
			a.actor.ClientID = primary.actor.ClientID
		}},
		{name: "registration reuses primary audience", body: claim, registration: registration, key: key, level: 2, status: 401, mutateSecondary: func(a *policyAuthority) {
			a.actor.DirectAudience = primary.actor.DirectAudience
		}},
		{name: "claim missing registration", body: claim, key: key, level: 2, status: 401},
		{name: "claim missing key", body: claim, registration: registration, level: 2, status: 400},
		{name: "claim reuses primary token", body: claim, registration: "bearer primary-jwt", key: key, level: 2, status: 401},
		{name: "read with registration", body: read, registration: registration, level: 1, status: 400},
		{name: "read with claim key", body: read, key: key, level: 1, status: 400},
		{name: "false claim with malformed registration", body: `{"claimWorkload":false}`, registration: "Other jwt", level: 2, status: 400},
		{name: "duplicate marker", body: `{"claimWorkload":false,"claimWorkload":true}`, registration: registration, key: key, level: 2, status: 400},
		{name: "noncanonical marker", body: `{"claim_workload":true}`, registration: registration, key: key, level: 2, status: 400},
		{name: "null marker", body: `{"claimWorkload":null}`, registration: registration, key: key, level: 2, status: 400},
		{name: "claim with nominated hop header", body: claim, registration: registration, key: key, level: 2, status: 400, modify: func(r *http.Request) {
			r.Header.Set("Connection", wirejson.RegistrationAuthorizationHeader)
		}},
		{name: "claim with duplicate registration", body: claim, registration: registration, key: key, level: 2, status: 401, modify: func(r *http.Request) {
			r.Header["x-iori-registration-authorization"] = []string{registration}
		}},
		{name: "claim with duplicate journal key", body: claim, registration: registration, key: key, level: 2, status: 400, modify: func(r *http.Request) {
			r.Header.Add(idempotencyHeader, key)
		}},
		{name: "claim with encoded content", body: claim, registration: registration, key: key, level: 2, status: 415, modify: func(r *http.Request) {
			r.Header.Set("Content-Encoding", "gzip")
		}},
		{name: "oversized read", body: strings.Repeat(" ", (256<<10)+1), level: 1, status: 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary.actor.Level, primary.actor.DirectAudience = tc.level, "iori-public"
			secondary.actor, secondary.authError, secondary.token = original, nil, ""
			if tc.mutateSecondary != nil {
				tc.mutateSecondary(secondary)
			}
			r := gatewayTestRequest(http.MethodPost, routeTestHosts.Primary, path, strings.NewReader(tc.body))
			r.Header.Set("Authorization", "Bearer primary-jwt")
			r.Header.Set("Content-Type", "application/json")
			if tc.registration != "" {
				r.Header.Set(wirejson.RegistrationAuthorizationHeader, tc.registration)
			}
			if tc.key != "" {
				r.Header.Set(idempotencyHeader, tc.key)
			}
			if tc.modify != nil {
				tc.modify(r)
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != tc.status || (w.Header().Get("WWW-Authenticate") == challenge) != tc.stepUp {
				t.Fatalf("got %d %q %s, want %d, step-up %t", w.Code, w.Header().Get("WWW-Authenticate"), w.Body, tc.status, tc.stepUp)
			}
			wantRegistration := (tc.body == claim && w.Code == http.StatusNoContent) || tc.mutateSecondary != nil
			if (secondary.token == "registration-jwt") != wantRegistration {
				t.Error("gateway used the registration credential outside an admitted claim")
			}
			select {
			case got := <-forwarded:
				want := forwardedRequest{Iori, path, tc.body, tc.registration, tc.key}
				if w.Code != http.StatusNoContent || got != want {
					t.Fatalf("unexpected upstream request %+v", got)
				}
			default:
				if w.Code == http.StatusNoContent {
					t.Fatal("authorized request did not reach Iori")
				}
			}
		})
	}
}
