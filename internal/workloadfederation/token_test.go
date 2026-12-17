// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"

	"github.com/PRO-Robotech/iori/internal/access"
)

const (
	federatedTestAssertion = "podHeader.podPayload.podSignature"
	federatedTestBearer    = "tokenHeader.tokenPayload.tokenSignature"
	federatedTestAudience  = "https://vault.runtime.test"
	federatedTestIssuer    = "https://kaname.runtime.test"
	federatedTestResponse  = `{"access_token":"tokenHeader.tokenPayload.tokenSignature","token_type":"Bearer","expires_in":60,"scope":""}`
)

type federatedTokenAuthority struct {
	t         *testing.T
	actor     access.Actor
	err       error
	source    context.Context
	callCount int
}

func (*federatedTokenAuthority) Issuer() string   { return federatedTestIssuer }
func (*federatedTokenAuthority) Audience() string { return federatedTestAudience }

func (a *federatedTokenAuthority) Authenticate(ctx context.Context, token string) (access.Actor, error) {
	a.source = ctx
	a.callCount++
	if token != federatedTestBearer {
		a.t.Error("ordinary admission received a changed OAuth credential")
		return access.Actor{}, access.ErrUnauthenticated
	}
	return a.actor, a.err
}

func (a *federatedTokenAuthority) Revalidate(ctx context.Context, actor access.Actor) error {
	if ctx.Err() != nil || actor != a.actor {
		return access.ErrUnauthenticated
	}
	return nil
}

func (a *federatedTokenAuthority) WithOriginalCredential(ctx context.Context, actor access.Actor, digest [sha256.Size]byte,
	preflight func(context.Context) error, use func(context.Context, []byte) error) error {
	if a.source.Err() != nil || ctx.Err() != nil || actor != a.actor || digest != sha256.Sum256([]byte(federatedTestBearer)) {
		return access.ErrUnavailable
	}
	if err := preflight(ctx); err != nil {
		return err
	}
	return use(ctx, []byte(federatedTestBearer))
}

func federatedTokenFixture(t *testing.T, handler http.Handler) (*TokenClient, *federatedTokenAuthority, TokenIdentity) {
	t.Helper()
	kaname := httptest.NewTLSServer(handler)
	t.Cleanup(kaname.Close)
	roots := x509.NewCertPool()
	roots.AddCert(kaname.Certificate())
	expected := TokenIdentity{ServiceAccountID: "sa-fixture", ClientID: "sack-fixture", AccountID: "acc-fixture",
		AssertionExpiresAt: time.Now().Add(time.Minute), Deadline: time.Now().Add(3 * time.Second)}
	admission := &federatedTokenAuthority{t: t, actor: access.Actor{
		SubjectID: "service_account:" + expected.ServiceAccountID, ClientID: expected.ClientID,
		AccountID: expected.AccountID, ExpiresAt: time.Now().Add(time.Minute),
	}}
	client, err := NewTokenClient(TokenConfig{Origin: kaname.URL, Audience: federatedTestAudience, RootCAs: roots,
		Timeout: 2 * time.Second}, admission)
	if err != nil {
		t.Fatal(err)
	}
	return client, admission, expected
}

func writeFederatedTestReply(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(federatedTestResponse))
}

func TestWorkloadFederatedTokenUsesOrdinaryGrant(t *testing.T) {
	var requests atomic.Int32
	client, admission, expected := federatedTokenFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		want := url.Values{"grant_type": {tokenpolicy.GrantTypeJWTBearer}, "assertion": {federatedTestAssertion}, "audience": {federatedTestAudience}}
		if r.TLS == nil || r.Method != http.MethodPost || r.URL.Path != "/iam/v1/token" || r.URL.RawQuery != "" ||
			r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Cache-Control") != "no-store" || r.ParseForm() != nil || !reflect.DeepEqual(r.PostForm, want) {
			t.Error("request did not match the exact native JWT-bearer grant")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeFederatedTestReply(w, r)
	}))
	var received Credential
	err := client.Exchange(t.Context(), []byte(federatedTestAssertion), expected, func(ctx context.Context, credential Credential) error {
		received = credential
		deadline, ok := ctx.Deadline()
		if !ok || !deadline.Equal(credential.ExpiresAt) || deadline.After(expected.Deadline) ||
			credential.Actor != admission.actor || credential.Digest != sha256.Sum256([]byte(federatedTestBearer)) {
			t.Error("callback did not receive the exact, bounded verified identity")
		}
		return admission.WithOriginalCredential(ctx, credential.Actor, credential.Digest, func(context.Context) error {
			return nil
		}, func(_ context.Context, original []byte) error {
			if string(original) != federatedTestBearer {
				t.Error("verified actor did not bind the exact original credential")
			}
			return nil
		})
	})
	if err != nil || requests.Load() != 1 || admission.callCount != 1 ||
		client.Issuer() != federatedTestIssuer || client.Audience() != federatedTestAudience ||
		received.Actor.SubjectID == "" || admission.source.Err() == nil {
		t.Fatalf("unexpected issuer admission or capability lifetime: %v", err)
	}
}

func TestWorkloadFederatedTokenRejectsInvalidReply(t *testing.T) {
	for _, tc := range []struct {
		name, body string
	}{
		{"duplicate token", strings.Replace(federatedTestResponse, `"scope":`, `"access_token":"other.payload.signature","scope":`, 1)},
		{"trailing JSON", federatedTestResponse + "{}"},
		{"unexpected refresh token", strings.Replace(federatedTestResponse, `"scope":`, `"refresh_token":"unexpected","scope":`, 1)},
		{"unexpected scope", strings.Replace(federatedTestResponse, `"scope":""`, `"scope":"other"`, 1)},
		{"noninteger lifetime", strings.Replace(federatedTestResponse, "60", "60.0", 1)},
		{"oversized response", strings.Repeat(" ", maxTokenResponseBytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, admission, expected := federatedTokenFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			err := client.Exchange(t.Context(), []byte(federatedTestAssertion), expected, func(context.Context, Credential) error {
				t.Error("invalid token reply reached the callback")
				return nil
			})
			if !errors.Is(err, access.ErrUnavailable) || admission.callCount != 0 {
				t.Fatalf("invalid token reply reached ordinary admission: %v", err)
			}
		})
	}
}

func TestWorkloadFederatedTokenChecksVerifiedActor(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*access.Actor)
	}{
		{"different ServiceAccount", func(a *access.Actor) { a.SubjectID = "service_account:other" }},
		{"different registered client", func(a *access.Actor) { a.ClientID = "sack-other" }},
		{"different account", func(a *access.Actor) { a.AccountID = "acc-other" }},
		{"human", func(a *access.Actor) { a.SubjectID = "user:sa-fixture" }},
		{"expired", func(a *access.Actor) { a.ExpiresAt = time.Now().Add(-time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, admission, expected := federatedTokenFixture(t, http.HandlerFunc(writeFederatedTestReply))
			tc.alter(&admission.actor)
			err := client.Exchange(t.Context(), []byte(federatedTestAssertion), expected, func(context.Context, Credential) error {
				t.Error("foreign or expired actor reached the callback")
				return nil
			})
			if !errors.Is(err, access.ErrUnauthenticated) || admission.callCount != 1 {
				t.Fatalf("verified actor mismatch returned %v", err)
			}
		})
	}
}

func TestTokenExchangeRecordsFixedFailureReasons(t *testing.T) {
	for _, tc := range []struct {
		name, assertion string
		status          int
		body            string
		authError       error
		wrongActor      bool
		want            error
		reason          prepareTokenReason
	}{
		{name: "input rejected before contacting Kaname", assertion: "malformed", want: access.ErrUnauthenticated, reason: "exchange_input_invalid"},
		{name: "Kaname refused", status: http.StatusUnauthorized, want: access.ErrUnauthenticated, reason: "kaname_401"},
		{name: "OAuth response rejected", status: http.StatusOK, body: `{}`, want: access.ErrUnavailable, reason: "oauth_response_invalid"},
		{name: "OAuth authentication failed", status: http.StatusOK, body: federatedTestResponse, authError: access.ErrUnauthenticated,
			want: access.ErrUnauthenticated, reason: "oauth_authentication_failed"},
		{name: "authenticated actor mismatched", status: http.StatusOK, body: federatedTestResponse, wrongActor: true,
			want: access.ErrUnauthenticated, reason: "actor_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			client, authority, expected := federatedTokenFixture(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if tc.status == 0 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			authority.err = tc.authError
			if tc.wrongActor {
				authority.actor.ClientID = "other-client"
			}
			assertion := tc.assertion
			if assertion == "" {
				assertion = federatedTestAssertion
			}
			diagnostic := new(prepareDiagnostic)
			ctx := context.WithValue(t.Context(), prepareFailureKey{}, diagnostic)
			err := client.Exchange(ctx, []byte(assertion), expected, func(context.Context, Credential) error {
				t.Fatal("failed exchange reached the callback")
				return nil
			})
			if err != tc.want || (requests.Load() == 0) != (tc.status == 0) {
				t.Fatalf("exchange returned %v and made %d requests", err, requests.Load())
			}
			if got := diagnostic.failure.Load(); got == nil || got.stage != prepareStageTokenExchange || got.tokenReason != tc.reason {
				t.Fatalf("unexpected exchange diagnostic: %+v", got)
			}
		})
	}
}

func TestWorkloadFederatedTokenDoesNotFollowRedirectOrReplay(t *testing.T) {
	var redirected atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(other.Close)
	var requests atomic.Int32
	client, admission, expected := federatedTokenFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Location", other.URL+tokenEndpoint)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		panic(http.ErrAbortHandler)
	}))
	use := func(context.Context, Credential) error {
		t.Error("redirect or lost response reached the callback")
		return nil
	}
	for _, assertion := range []string{federatedTestAssertion, "newHeader.newPayload.newSignature"} {
		if err := client.Exchange(t.Context(), []byte(assertion), expected, use); !errors.Is(err, access.ErrUnavailable) {
			t.Fatalf("ambiguous issuance returned %v", err)
		}
	}
	if requests.Load() != 2 || redirected.Load() != 0 || admission.callCount != 0 {
		t.Fatal("token client forwarded or replayed an assertion after an uncertain result")
	}
}
