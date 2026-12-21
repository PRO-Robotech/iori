// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
)

const localFederationAudience = "https://kaname.example"

func TestLocalTokenReviewBindsBothAssertions(t *testing.T) {
	profile := testNativeReviewClaims()
	federation := profile
	federation.Audiences = []string{localFederationAudience}
	federation.JWTID = "484a1505-ec97-45de-b896-50a9ed42cd52"
	profileAssertion := testReviewAssertion(t, profile)
	federationAssertion := testReviewAssertion(t, federation)
	var reviews atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reviews.Add(1)
		var request tokenReviewRequest
		if r.Method != http.MethodPost || r.URL.Path != tokenReviewPath || r.Header.Get("Authorization") != "Bearer "+testReviewBearer ||
			json.NewDecoder(r.Body).Decode(&request) != nil || len(request.Spec.Audiences) != 1 {
			t.Error("unexpected native TokenReview request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receipt := testReviewReceipt(request)
		receipt.Status.Audiences = request.Spec.Audiences
		switch request.Spec.Token {
		case string(profileAssertion):
		case string(federationAssertion):
			receipt.Status.User.Extra[reviewCredentialID] = []string{"JTI=" + federation.JWTID}
		default:
			t.Error("unexpected native assertion")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if err := json.NewEncoder(w).Encode(receipt); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	direct, err := NewTokenReviewer(testReviewConfig(server))
	if err != nil {
		t.Fatal(err)
	}
	worker, err := direct.LocalHandler(testReviewAudience, localFederationAudience)
	if err != nil {
		t.Fatal(err)
	}
	client, path := newLocalReviewTestClient(t, time.Second)
	nonces := make(map[string]struct{})
	startLocalReviewTestWorker(t, path, func(ctx context.Context, raw []byte, confirm controlpull.Confirm) ([]byte, error) {
		var request localTokenReviewRequest
		if !decodeUniqueReviewJSON(raw, &request) {
			t.Error("malformed local TokenReview request")
			return nil, ErrTokenReviewUnavailable
		}
		if _, repeated := nonces[request.Nonce]; repeated {
			t.Error("local TokenReview reissued a nonce")
		}
		nonces[request.Nonce] = struct{}{}
		return worker(ctx, raw, confirm)
	})
	if checked, err := reviewPodAssertions(t.Context(), client, testReviewPod, profileAssertion, federationAssertion,
		testReviewAudience, localFederationAudience); err != nil || checked.pod != testReviewPod ||
		!checked.expiresAt.Equal(time.Unix(profile.ExpiresAt, 0)) || reviews.Load() != 2 {
		t.Fatalf("bound pair failed after %d native reviews: %v", reviews.Load(), err)
	}
	wrongPod := testReviewPod
	wrongPod.PodUID = "replaced"
	for _, tc := range []struct {
		name     string
		audience string
		pod      PodBinding
		reviews  int32
	}{
		{"foreign audience", "https://foreign.test", testReviewPod, 2},
		{"different Pod", testReviewAudience, wrongPod, 3},
		{"swapped allowed audience", localFederationAudience, testReviewPod, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := client.Review(t.Context(), profileAssertion, tc.audience, tc.pod)
			if !errors.Is(err, ErrTokenReviewDenied) || got != (ReviewedToken{}) || reviews.Load() != tc.reviews {
				t.Fatalf("review returned %v after %d native requests", err, reviews.Load())
			}
		})
	}
}

func TestLocalTokenReviewRejectsUnboundResponse(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*localTokenReviewResponse)
	}{
		{"wrong request", func(r *localTokenReviewResponse) { r.RequestHash = "different" }},
		{"wrong nonce", func(r *localTokenReviewResponse) { r.Nonce = "different" }},
		{"wrong JWT id", func(r *localTokenReviewResponse) { r.JWTID = "484a1505-ec97-45de-b896-50a9ed42cd52" }},
		{"wrong expiry", func(r *localTokenReviewResponse) { r.ExpiresAt++ }},
		{"denial with credential facts", func(r *localTokenReviewResponse) { r.Denied = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, path := newLocalReviewTestClient(t, time.Second)
			claims := testNativeReviewClaims()
			var requests atomic.Int32
			startLocalReviewTestWorker(t, path, func(_ context.Context, raw []byte, _ controlpull.Confirm) ([]byte, error) {
				requests.Add(1)
				var request localTokenReviewRequest
				if !decodeUniqueReviewJSON(raw, &request) {
					return nil, ErrTokenReviewUnavailable
				}
				response := localTokenReviewResponse{Nonce: request.Nonce, RequestHash: localReviewRequestHash(raw), JWTID: claims.JWTID, ExpiresAt: claims.ExpiresAt}
				tc.change(&response)
				return json.Marshal(response)
			})
			result, err := client.Review(t.Context(), testReviewAssertion(t, claims), testReviewAudience, testReviewPod)
			if !errors.Is(err, ErrTokenReviewUnavailable) || result != (ReviewedToken{}) || requests.Load() != 1 {
				t.Fatalf("invalid response returned %v after %d requests", err, requests.Load())
			}
		})
	}
}

func TestLocalTokenReviewRejectsInvalidRequestBeforeNativeCall(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(server.Close)
	direct, err := NewTokenReviewer(testReviewConfig(server))
	if err != nil {
		t.Fatal(err)
	}
	worker, err := direct.LocalHandler(testReviewAudience, localFederationAudience)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*localTokenReviewRequest)
	}{
		{"deadline mismatch", func(r *localTokenReviewRequest) { r.Deadline++ }},
		{"invalid nonce", func(r *localTokenReviewRequest) { r.Nonce = "short" }},
		{"foreign audience", func(r *localTokenReviewRequest) { r.Audience = "https://foreign.test" }},
		{"missing Pod binding", func(r *localTokenReviewRequest) { r.Pod.PodUID = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			request := localTokenReviewRequest{Nonce: "c34ca475e315e96377ddfb14b09d7b17", Deadline: deadline.UnixNano(),
				Assertion: testReviewAssertion(t, testNativeReviewClaims()), Audience: testReviewAudience, Pod: testReviewPod}
			tc.change(&request)
			raw, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			if reply, err := worker(ctx, raw, nil); !errors.Is(err, ErrTokenReviewUnavailable) || len(reply) != 0 || calls.Load() != 0 {
				t.Fatalf("invalid request reached native review or returned unexpected status: %v, %d calls", err, calls.Load())
			}
		})
	}
}

func TestLocalTokenReviewTimeoutAndDisconnect(t *testing.T) {
	assertion := testReviewAssertion(t, testNativeReviewClaims())
	t.Run("no waiting controller", func(t *testing.T) {
		client, _ := newLocalReviewTestClient(t, 50*time.Millisecond)
		if _, err := client.Review(t.Context(), assertion, testReviewAudience, testReviewPod); !errors.Is(err, ErrTokenReviewUnavailable) {
			t.Fatalf("missing controller returned %v", err)
		}
	})
	t.Run("active review loses controller", func(t *testing.T) {
		client, path := newLocalReviewTestClient(t, time.Second)
		started, canceled := make(chan struct{}), make(chan struct{})
		var reviews atomic.Int32
		stop := startLocalReviewTestWorker(t, path, func(ctx context.Context, _ []byte, _ controlpull.Confirm) ([]byte, error) {
			reviews.Add(1)
			close(started)
			<-ctx.Done()
			close(canceled)
			return nil, ctx.Err()
		})
		result := make(chan error, 1)
		go func() {
			_, err := client.Review(t.Context(), assertion, testReviewAudience, testReviewPod)
			result <- err
		}()
		waitLocalReviewTest(t, started)
		stop()
		waitLocalReviewTest(t, canceled)
		if err := waitLocalReviewTest(t, result); !errors.Is(err, ErrTokenReviewUnavailable) || reviews.Load() != 1 {
			t.Fatalf("controller disconnect returned %v after %d reviews", err, reviews.Load())
		}
	})
}

func newLocalReviewTestClient(t *testing.T, timeout time.Duration) (*TokenReviewer, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "iori-review-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "api", "review.sock")
	queue, err := controlpull.Listen(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = queue.Close() })
	client, err := NewLocalTokenReviewer(queue, testReviewIssuer, testReviewAudience, localFederationAudience, timeout)
	if err != nil {
		t.Fatal(err)
	}
	return client, path
}

func startLocalReviewTestWorker(t *testing.T, path string, handle controlpull.Handler) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- controlpull.Run(ctx, path, 1, handle) }()
	t.Cleanup(func() {
		cancel()
		if err := waitLocalReviewTest(t, done); !errors.Is(err, context.Canceled) {
			t.Errorf("worker returned %v", err)
		}
	})
	return cancel
}

func waitLocalReviewTest[T any](t *testing.T, result <-chan T) T {
	t.Helper()
	select {
	case got := <-result:
		return got
	case <-time.After(4 * time.Second):
		t.Fatal("local TokenReview operation timed out")
		var zero T
		return zero
	}
}
