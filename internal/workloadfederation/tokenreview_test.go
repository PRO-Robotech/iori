// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testReviewAudience = "https://kaname.example/workload"
	testReviewIssuer   = "https://kubernetes.default.svc.cluster.local"
	testReviewJWTID    = "782a9519-8d55-4697-895f-92325a0f695a"
	testReviewBearer   = "dedicated-reviewer.test.value"
)

var testReviewPod = PodBinding{
	Namespace: "account-a", ServiceAccount: "payments", ServiceAccountUID: "67465a57-4d6b-418c-9c83-658aee427c06",
	PodName: "payments-74d9d", PodUID: "585f015a-2c3b-4cee-ba34-2fa79650675c",
}

func TestTokenReviewerBindsExactNativeResponse(t *testing.T) {
	cases := []struct {
		name   string
		claims func(*nativeReviewClaims)
		review func(*tokenReviewReceipt)
		body   func([]byte) []byte
		want   error
	}{
		{name: "native Pod-bound credential"},
		{name: "unauthenticated", review: func(r *tokenReviewReceipt) { r.Status.Authenticated = false }, want: ErrTokenReviewDenied},
		{name: "authenticator error", review: func(r *tokenReviewReceipt) { r.Status.Error = "sensitive remote error" }, want: ErrTokenReviewDenied},
		{name: "wrong namespace", review: func(r *tokenReviewReceipt) { r.Status.User.Username = "system:serviceaccount:other:payments" }, want: ErrTokenReviewDenied},
		{name: "foreign service account UID", review: func(r *tokenReviewReceipt) { r.Status.User.UID = "replacement" }, want: ErrTokenReviewDenied},
		{name: "missing Pod name", review: func(r *tokenReviewReceipt) { delete(r.Status.User.Extra, reviewPodNameKey) }, want: ErrTokenReviewDenied},
		{name: "multiple Pod UIDs", review: func(r *tokenReviewReceipt) {
			r.Status.User.Extra[reviewPodUIDKey] = []string{testReviewPod.PodUID, "foreign"}
		}, want: ErrTokenReviewDenied},
		{name: "foreign Pod UID", review: func(r *tokenReviewReceipt) { r.Status.User.Extra[reviewPodUIDKey] = []string{"replacement"} }, want: ErrTokenReviewDenied},
		{name: "wrong validated audience", review: func(r *tokenReviewReceipt) { r.Status.Audiences = []string{"foreign"} }, want: ErrTokenReviewDenied},
		{name: "multiple validated audiences", review: func(r *tokenReviewReceipt) { r.Status.Audiences = []string{testReviewAudience, "foreign"} }, want: ErrTokenReviewDenied},
		{name: "multiple claimed audiences", claims: func(c *nativeReviewClaims) { c.Audiences = append(c.Audiences, "foreign") }, want: ErrTokenReviewDenied},
		{name: "foreign cluster issuer", claims: func(c *nativeReviewClaims) { c.Issuer = "https://foreign.example" }, want: ErrTokenReviewDenied},
		{name: "missing Pod binding in JWT", claims: func(c *nativeReviewClaims) { c.Kubernetes.Pod = nativeReviewRef{} }, want: ErrTokenReviewDenied},
		{name: "wrong namespace in JWT", claims: func(c *nativeReviewClaims) { c.Kubernetes.Namespace = "foreign" }, want: ErrTokenReviewDenied},
		{name: "wrong service account UID in JWT", claims: func(c *nativeReviewClaims) { c.Kubernetes.ServiceAccount.UID = "foreign" }, want: ErrTokenReviewDenied},
		{name: "expired", claims: func(c *nativeReviewClaims) { c.ExpiresAt = c.IssuedAt }, want: ErrTokenReviewDenied},
		{name: "future validity", claims: func(c *nativeReviewClaims) { c.NotBefore = c.ExpiresAt }, want: ErrTokenReviewDenied},
		{name: "wrong JWT ID", review: func(r *tokenReviewReceipt) { r.Status.User.Extra[reviewCredentialID] = []string{"JTI=foreign"} }, want: ErrTokenReviewDenied},
		{name: "different reviewed token", review: func(r *tokenReviewReceipt) { r.Spec.Token = "wrong.token.bytes" }, want: ErrTokenReviewUnavailable},
		{name: "wrong echoed audience", review: func(r *tokenReviewReceipt) { r.Spec.Audiences = []string{"foreign"} }, want: ErrTokenReviewUnavailable},
		{name: "duplicate UID", body: func(raw []byte) []byte {
			return []byte(strings.Replace(string(raw), `"uid":`, `"UID":"wrong","uid":`, 1))
		}, want: ErrTokenReviewUnavailable},
		{name: "trailing value", body: func(raw []byte) []byte { return append(raw, []byte(`{}`)...) }, want: ErrTokenReviewUnavailable},
		{name: "oversized receipt", body: func(raw []byte) []byte { return append(raw, make([]byte, maxReviewResponse)...) }, want: ErrTokenReviewUnavailable},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			claims := testNativeReviewClaims()
			if test.claims != nil {
				test.claims(&claims)
			}
			assertion := testReviewAssertion(t, claims)
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				var request tokenReviewRequest
				if r.Method != http.MethodPost || r.URL.RequestURI() != tokenReviewPath || r.ProtoMajor != 1 || !r.Close ||
					!reflect.DeepEqual(r.Header.Values("Authorization"), []string{"Bearer " + testReviewBearer}) ||
					r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&request) != nil ||
					request.Kind != tokenReviewKind || request.APIVersion != tokenReviewVersion ||
					request.Spec.Token != string(assertion) || !soleReviewValue(request.Spec.Audiences, testReviewAudience) {
					t.Error("unexpected TokenReview transport or request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				receipt := testReviewReceipt(request)
				if test.review != nil {
					test.review(&receipt)
				}
				raw, err := json.Marshal(receipt)
				if err != nil {
					t.Errorf("encoding TokenReview fixture: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				if test.body != nil {
					raw = test.body(raw)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write(raw)
			}))
			defer server.Close()
			client, err := NewTokenReviewer(testReviewConfig(server))
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.Review(t.Context(), assertion, testReviewAudience, testReviewPod)
			if !errors.Is(err, test.want) {
				t.Fatalf("review error = %v, want %v", err, test.want)
			}
			if test.want == nil && (result.JWTID != testReviewJWTID || !result.ExpiresAt.Equal(time.Unix(claims.ExpiresAt, 0))) {
				t.Fatalf("unexpected reviewed credential: %+v", result)
			}
			if test.want != nil && result != (ReviewedToken{}) {
				t.Fatal("failed review returned credential facts")
			}
			if requests.Load() != 1 {
				t.Fatalf("TokenReview requests = %d, want 1", requests.Load())
			}
		})
	}
}

func TestTokenReviewerClearsBodyAfterEarlyResponse(t *testing.T) {
	const assertion = "profile.jwt.sig"
	transport := &earlyTokenReviewResponse{}
	reviewer := &TokenReviewer{endpoint: "https://kubernetes.example" + tokenReviewPath, transport: transport}
	if _, err := reviewer.exchange(t.Context(), testReviewBearer, assertion, testReviewAudience); !errors.Is(err, ErrTokenReviewUnavailable) {
		t.Fatalf("early response error = %v, want %v", err, ErrTokenReviewUnavailable)
	}
	request := transport.request
	if request == nil {
		t.Fatal("TokenReview did not reach the transport")
	}
	defer request.Body.Close()
	var first [1]byte
	if n, err := request.Body.Read(first[:]); n != 1 || err != nil || first[0] != '{' {
		t.Fatal("request body was modified before transport Close")
	}
	body, ok := request.Body.(*tokenReviewBody)
	if !ok {
		t.Fatal("request body does not own the TokenReview payload")
	}
	payload := body.data
	if request.ContentLength <= 0 || request.ContentLength != int64(len(payload)) || request.GetBody != nil || !request.Close {
		t.Fatal("TokenReview changed request length, replay or connection behavior")
	}

	read := make(chan struct{})
	go func() {
		defer close(read)
		_, _ = request.Body.Read(make([]byte, 1))
	}()
	err := request.Body.Close()
	<-read
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range payload {
		if value != 0 {
			t.Fatal("transport Close did not clear the request payload")
		}
	}
	if n, err := request.Body.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal("request body remained readable after transport Close")
	}
}

// The transport can return a rejection before it finishes with the request.
type earlyTokenReviewResponse struct {
	request *http.Request
}

func (r *earlyTokenReviewResponse) RoundTrip(req *http.Request) (*http.Response, error) {
	r.request = req
	return &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       http.NoBody,
	}, nil
}

func TestTokenReviewerPinsOriginAndAuthorizesTransportSeparately(t *testing.T) {
	var alternateRequests, reviewRequests atomic.Int32
	alternate := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		alternateRequests.Add(1)
	}))
	defer alternate.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reviewRequests.Add(1)
		http.Redirect(w, r, alternate.URL+tokenReviewPath, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	config := testReviewConfig(origin)
	assertion := testReviewAssertion(t, testNativeReviewClaims())
	client, err := NewTokenReviewer(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Review(t.Context(), assertion, testReviewAudience, testReviewPod); !errors.Is(err, ErrTokenReviewUnavailable) {
		t.Fatalf("redirect error = %v", err)
	}
	config.RootCAs = x509.NewCertPool()
	client, err = NewTokenReviewer(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Review(t.Context(), assertion, testReviewAudience, testReviewPod); !errors.Is(err, ErrTokenReviewUnavailable) {
		t.Fatalf("untrusted origin error = %v", err)
	}
	config = testReviewConfig(origin)
	config.Credential = func(context.Context) (string, error) { return string(assertion), nil }
	client, err = NewTokenReviewer(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Review(t.Context(), assertion, testReviewAudience, testReviewPod); !errors.Is(err, ErrTokenReviewUnavailable) {
		t.Fatalf("same credential error = %v", err)
	}
	if alternateRequests.Load() != 0 || reviewRequests.Load() != 1 {
		t.Fatalf("requests to alternate = %d, to review origin = %d", alternateRequests.Load(), reviewRequests.Load())
	}
}

func testNativeReviewClaims() nativeReviewClaims {
	now := time.Now().Unix()
	return nativeReviewClaims{
		Issuer: testReviewIssuer, Subject: testReviewPod.username(), Audiences: []string{testReviewAudience}, JWTID: testReviewJWTID,
		IssuedAt: now - 1, NotBefore: now - 1, ExpiresAt: now + 120,
		Kubernetes: nativeReviewObject{
			Namespace:      testReviewPod.Namespace,
			ServiceAccount: nativeReviewRef{Name: testReviewPod.ServiceAccount, UID: testReviewPod.ServiceAccountUID},
			Pod:            nativeReviewRef{Name: testReviewPod.PodName, UID: testReviewPod.PodUID},
			Node:           nativeReviewRef{Name: "worker-a", UID: "95ab7a74-5f22-4ca4-b1ef-4adc2ef70f73"},
		},
	}
}

func testReviewAssertion(t *testing.T, claims nativeReviewClaims) []byte {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	// The fake review origin stands in for kube-apiserver signature verification.
	return []byte("eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln")
}

func testReviewReceipt(request tokenReviewRequest) tokenReviewReceipt {
	return tokenReviewReceipt{
		tokenReviewRequest: request,
		Metadata:           json.RawMessage(`{"creationTimestamp":null}`),
		Status: tokenReviewStatus{
			Authenticated: true, Audiences: []string{testReviewAudience},
			User: tokenReviewUserInfo{
				Username: testReviewPod.username(), UID: testReviewPod.ServiceAccountUID,
				Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + testReviewPod.Namespace, "system:authenticated"},
				Extra: map[string][]string{
					reviewPodNameKey: {testReviewPod.PodName}, reviewPodUIDKey: {testReviewPod.PodUID},
					reviewCredentialID:                       {"JTI=" + testReviewJWTID},
					"authentication.kubernetes.io/node-name": {"worker-a"},
				},
			},
		},
	}
}

func testReviewConfig(server *httptest.Server) TokenReviewConfig {
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return TokenReviewConfig{
		Origin: server.URL, Issuer: testReviewIssuer, RootCAs: roots, Timeout: time.Second,
		Credential: func(context.Context) (string, error) { return testReviewBearer, nil },
	}
}
