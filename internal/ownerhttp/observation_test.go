// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestObservationRoundTrip(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	q := NewObservationQueue(ctx)
	cfg := testOwnerConfigFor(t, true, q.ServeHTTP)
	body := []byte(`{"value":"` + strings.Repeat("a", observationSize-len(`{"value":""}`)) + `"}`)
	var calls atomic.Int32
	stopped := make(chan error, 1)
	go func() {
		stopped <- RunObserver(ctx, cfg, 2, func(work context.Context, request []byte) ([]byte, error) {
			calls.Add(1)
			deadline, ok := work.Deadline()
			if !ok || time.Until(deadline) > observationWorkTime || !bytes.Equal(request, body) {
				t.Error("unexpected typed intent or deadline")
			}
			return body, nil
		})
	}()
	got, err := q.Observe(ctx, body)
	if err != nil || !bytes.Equal(got, body) || calls.Load() != 1 {
		t.Fatalf("Observe returned %d bytes, error %v, calls %d", len(got), err, calls.Load())
	}
	cancel()
	if err := observationTestWait(t, stopped); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunObserver returned %v", err)
	}
}

func TestObservationRejectsIncompleteExchange(t *testing.T) {
	for _, mode := range []string{"disconnect after intent", "disconnect after receipt", "trailing line", "malformed result", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			q := NewObservationQueue(t.Context())
			client := observationTestClient(t, q.ServeHTTP)
			attempt := make(chan error, 1)
			var intents atomic.Int32
			go func() {
				stage := 0
				attempt <- client.ExchangeLines(t.Context(), []byte(observationOpening), func(line []byte) ([]byte, error) {
					stage++
					if stage == 2 && string(line) == observationReceipt {
						if mode == "trailing line" {
							return []byte(`{"extra":true}`), nil
						}
						return nil, ErrUnavailable
					}
					if stage != 1 {
						t.Error("received an unexpected response line")
						return nil, ErrInvalidResponse
					}
					_, intent, ok := decodeObservationIntent(line, time.Now())
					if !ok || string(intent) != "{}" {
						t.Error("received a malformed intent")
						return nil, ErrInvalidResponse
					}
					intents.Add(1)
					switch mode {
					case "disconnect after intent":
						return nil, ErrUnavailable
					case "malformed result":
						return []byte(`{}{}`), nil
					case "overflow":
						return []byte(`{"value":"` + strings.Repeat("a", observationSize) + `"}`), nil
					default:
						return []byte(`{"result":true}`), nil
					}
				})
			}()
			if got, err := q.Observe(t.Context(), []byte(`{}`)); got != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("Observe returned %q, %v", got, err)
			}
			if err := observationTestWait(t, attempt); err == nil || intents.Load() != 1 {
				t.Fatalf("exchange error %v, attempts %d", err, intents.Load())
			}
		})
	}
}

func TestObservationCancellationAndExpiry(t *testing.T) {
	for _, mode := range []string{"cancel", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			q := NewObservationQueue(t.Context())
			client := observationTestClient(t, q.ServeHTTP)
			started := make(chan struct{})
			attempt := make(chan error, 1)
			go func() {
				attempt <- client.pullObservation(t.Context(), func(ctx context.Context, _ []byte) ([]byte, error) {
					close(started)
					<-ctx.Done()
					return []byte(`{"late":true}`), nil
				})
			}()
			timeout := observationWorkTime
			if mode == "expiry" {
				timeout = time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				got, err := q.Observe(ctx, []byte(`{}`))
				if got != nil {
					t.Errorf("accepted stale response %q", got)
				}
				result <- err
			}()
			observationTestWait(t, started)
			if mode == "cancel" {
				cancel()
			}
			if err := observationTestWait(t, result); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("Observe returned %v", err)
			}
			if err := observationTestWait(t, attempt); err == nil {
				t.Fatal("observer accepted a response after the exchange was canceled")
			}
		})
	}
}

func TestObservationWorkerCancelsOnStreamReset(t *testing.T) {
	started := make(chan struct{})
	client := observationTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		line, err := bufio.NewReader(r.Body).ReadString('\n')
		if err != nil || line != observationOpening+"\n" {
			t.Error("missing observation opening")
			return
		}
		w.Header().Set("Content-Type", observationMediaType)
		control := http.NewResponseController(w)
		deadline := time.Now().Add(observationWorkTime)
		if !writeObservationLine(w, control, encodeObservationIntent(deadline, []byte(`{}`))) {
			return
		}
		select {
		case <-started:
			panic(http.ErrAbortHandler)
		case <-r.Context().Done():
		}
	})
	finished := make(chan error, 1)
	go func() {
		finished <- client.pullObservation(t.Context(), func(ctx context.Context, _ []byte) ([]byte, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		})
	}()
	observationTestWait(t, started)
	if err := observationTestWait(t, finished); err == nil {
		t.Fatal("observer accepted a reset stream")
	}
}

func TestObservationQueueOverflowAndShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	q := NewObservationQueue(ctx)
	results := make(chan error, observationLimit)
	for range observationLimit {
		go func() {
			_, err := q.Observe(t.Context(), []byte(`{}`))
			results <- err
		}()
	}
	until := time.Now().Add(time.Second)
	for len(q.jobs) != observationLimit && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if len(q.jobs) != observationLimit {
		t.Fatal("observation queue did not fill")
	}
	if result, err := q.Observe(t.Context(), []byte(`{}`)); result != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("overflow returned %q, %v", result, err)
	}
	cancel()
	for range observationLimit {
		if err := observationTestWait(t, results); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("shutdown returned %v", err)
		}
	}
	if len(q.jobs) != 0 {
		t.Fatal("shutdown leaked observation slots")
	}
}

func TestObservationStalePeer(t *testing.T) {
	q := NewObservationQueue(t.Context())
	client := observationTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		state := *r.TLS
		leaf := *r.TLS.PeerCertificates[0]
		leaf.NotAfter = time.Now().Add(-time.Second)
		state.VerifiedChains = slices.Clone(state.VerifiedChains)
		state.VerifiedChains[0] = slices.Clone(state.VerifiedChains[0])
		state.VerifiedChains[0][0] = &leaf
		r.TLS = &state
		q.ServeHTTP(w, r)
	})
	if err := client.ExchangeLines(t.Context(), []byte(observationOpening), func([]byte) ([]byte, error) {
		t.Error("expired certificate reached the queue")
		return nil, nil
	}); err == nil {
		t.Fatal("accepted an expired peer")
	}
}

func TestObservationEnvelopeRejection(t *testing.T) {
	q := NewObservationQueue(t.Context())
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Method = http.MethodGet },
		func(r *http.Request) { r.ProtoMajor = 1 },
		func(r *http.Request) { r.TLS.Version = tls.VersionTLS12 },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer extra") },
		func(r *http.Request) { r.Header.Set("Cookie", "token=extra") },
		func(r *http.Request) { r.Header.Add("Content-Type", observationMediaType) },
		func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		func(r *http.Request) { r.ContentLength = 16 },
		func(r *http.Request) { r.Trailer = http.Header{"Authorization": nil} },
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://example.test/observe", strings.NewReader(observationOpening+"\n"))
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: "h2"}
		r.ProtoMajor = 2
		r.ContentLength = -1
		r.Header.Set("Accept", observationMediaType)
		r.Header.Set("Content-Type", observationMediaType)
		if !validObservationEnvelope(r) {
			t.Fatal("test did not begin with a valid envelope")
		}
		change(r)
		w := httptest.NewRecorder()
		q.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid envelope returned HTTP %d", w.Code)
		}
	}
}

func TestObservationIntentParsing(t *testing.T) {
	now := time.Now()
	until := now.Add(time.Second)
	deadline, payload, ok := decodeObservationIntent(encodeObservationIntent(until, []byte(`{"target":"job"}`)), now)
	if !ok || !deadline.Equal(until) || string(payload) != `{"target":"job"}` {
		t.Fatalf("decoded deadline %v, payload %q, valid %v", deadline, payload, ok)
	}
	for _, input := range [][]byte{
		encodeObservationIntent(now, []byte("{}")),
		encodeObservationIntent(until, []byte("null")),
		encodeObservationIntent(until, []byte(`{}{}`)),
		encodeObservationIntent(until, []byte(`{"value":"`+strings.Repeat("a", observationSize)+`"}`)),
		[]byte(`[null,{}]`),
		[]byte(`[1,{},{}]`),
		[]byte(`{"until":1,"request":{}}`),
	} {
		if _, _, ok := decodeObservationIntent(input, now); ok {
			t.Fatalf("accepted malformed intent with %d bytes", len(input))
		}
	}
	for _, raw := range [][]byte{[]byte(""), []byte("{}\n"), []byte("[]"), []byte{'{', '"', 0xff, '"', ':', '1', '}'}} {
		if validObservationBody(raw) {
			t.Fatalf("accepted malformed JSON body %q", raw)
		}
	}
}

func observationTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	cfg := testOwnerConfigFor(t, true, handler)
	cfg.RequireHTTP2 = true
	cfg.MinTLSVersion = tls.VersionTLS13
	cfg.Timeout = observationStreamTime
	cfg.RequestLimit = 2*observationSize + 100 // Tests can send invalid trailing or oversized data.
	cfg.ResponseLimit = observationIntentSize + len(observationReceipt) + 2
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func observationTestWait[T any](t *testing.T, channel <-chan T) T {
	t.Helper()
	select {
	case value := <-channel:
		return value
	case <-time.After(3 * time.Second):
		t.Fatal("observation exchange did not finish")
		var zero T
		return zero
	}
}
