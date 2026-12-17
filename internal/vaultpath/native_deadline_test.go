// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func TestNativeWorkloadGuardSeparatesOpeningAndObservationDeadlines(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		openingLife, authenticationTime time.Duration
		observationTime, observeLimit   time.Duration
		credentialLife, parentLimit     time.Duration
		enrollmentLife, closingLimit    time.Duration
		wantError                       error
	}{
		{name: "full observation budget after authentication", openingLife: 3 * time.Second, authenticationTime: 2500 * time.Millisecond,
			observationTime: 14999 * time.Millisecond, observeLimit: 17500 * time.Millisecond,
			credentialLife: time.Minute, parentLimit: 21 * time.Second, enrollmentLife: time.Minute, closingLimit: 3 * time.Second},
		{name: "signed opening expires during authentication", openingLife: 2 * time.Second, authenticationTime: 2 * time.Second,
			credentialLife: time.Minute, parentLimit: 21 * time.Second, wantError: errIAMDenied},
		{name: "observation budget ends at fifteen seconds", openingLife: 3 * time.Second, authenticationTime: 2500 * time.Millisecond,
			observationTime: 15 * time.Second, observeLimit: 17500 * time.Millisecond,
			credentialLife: time.Minute, parentLimit: 21 * time.Second, enrollmentLife: time.Minute, wantError: vaultkv.ErrUnavailable},
		{name: "credential expiry bounds observation", openingLife: 3 * time.Second, authenticationTime: time.Second,
			observationTime: 4 * time.Second, observeLimit: 5 * time.Second, credentialLife: 5 * time.Second,
			parentLimit: 21 * time.Second, enrollmentLife: time.Minute, wantError: vaultkv.ErrUnavailable},
		{name: "caller deadline bounds observation", openingLife: 3 * time.Second, authenticationTime: time.Second,
			observationTime: 4 * time.Second, observeLimit: 5 * time.Second, credentialLife: time.Minute,
			parentLimit: 5 * time.Second, enrollmentLife: time.Minute, wantError: vaultkv.ErrUnavailable},
		{name: "enrollment still bounds closing", openingLife: 3 * time.Second, authenticationTime: time.Second,
			observationTime: time.Second, observeLimit: 16 * time.Second, credentialLife: time.Minute,
			parentLimit: 21 * time.Second, enrollmentLife: 4 * time.Second, closingLimit: 2 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				endpoint := nativeDeadlineTestEndpoint()
				signer, verifier, op, _ := nativeDispatchTestProof(t, endpoint)
				op.Deadline = started.Add(tc.openingLife)
				op.Token.Actor.ExpiresAt = started.Add(tc.credentialLife)
				proof, err := signer.SignObservation(started, op)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), tc.parentLimit)
				defer cancel()
				authority := &nativeDeadlineAuthority{authenticate: func(ctx context.Context, bearer string) (access.Actor, error) {
					deadline, ok := ctx.Deadline()
					if !ok || !deadline.Equal(op.Deadline) || bearer != dispatchTestBearer {
						t.Fatal("opening authentication did not retain the original credential and signed deadline")
					}
					time.Sleep(tc.authenticationTime)
					return op.Token.Actor, nil
				}, issuer: op.Token.Issuer, audience: op.Token.Audience}
				observations := 0
				guard := &WorkloadHandler{config: Config{CallerURI: handlerPeer, Timeout: vaultkv.MaxOperationTime, Endpoint: endpoint},
					native: &nativeWorkloadAccess{verifier: verifier, resolve: func(opening context.Context, approval workloadgrant.Approval) (NativeWorkloadScope, error) {
						deadline, ok := opening.Deadline()
						if !ok || !deadline.Equal(op.Deadline) || approval != op.Approval {
							t.Fatal("scope opening did not retain the original approval and signed deadline")
						}
						return NativeWorkloadScope{Projection: func(observe context.Context, _ workloadgrant.Request, _ string) (time.Time, error) {
							observations++
							deadline, ok := observe.Deadline()
							if !ok || !deadline.Equal(started.Add(tc.observeLimit)) || time.Since(started) != tc.authenticationTime {
								t.Fatalf("observation began at %s with deadline %s, want %s and %s",
									time.Since(started), deadline.Sub(started), tc.authenticationTime, tc.observeLimit)
							}
							time.Sleep(tc.observationTime)
							return started.Add(tc.enrollmentLife), nil
						}}, nil
					}, newAuthority: func(workloadgrant.Approval) (Authority, func(), error) { return authority, nil, nil }}}
				request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/"+op.Reference.Path+"?version="+op.Reference.Version, http.NoBody)
				request.TLS = handlerClientTLS(t)
				challenged := false
				response := &nativeTestRecorder{ResponseRecorder: httptest.NewRecorder(), challenge: func(nonce string) {
					challenged = true
					if tc.wantError != nil {
						t.Fatal("expired phase issued a challenge")
					}
					closing := nativeClosingOperation(ctx, op, nonce, time.Now())
					reply, err := signer.Sign(time.Now(), closing)
					if err != nil {
						t.Fatal(err)
					}
					request.Body = io.NopCloser(strings.NewReader(reply))
				}}
				admission, err := guard.admitNative(ctx, response, request, dispatchTestBearer, proof)
				if admission.close != nil {
					defer admission.close()
				}
				if err != tc.wantError || challenged != (tc.closingLimit != 0) || (observations == 1) != (tc.observeLimit != 0) {
					t.Fatalf("unexpected admission result: error=%v challenge=%t observations=%d", err, challenged, observations)
				}
				if challenged {
					wantDeadline := started.Add(tc.authenticationTime + tc.observationTime + tc.closingLimit)
					if !admission.deadline.Equal(wantDeadline) || !response.readDeadline.Equal(wantDeadline) || !response.writeDeadline.Equal(wantDeadline) {
						t.Fatalf("closing deadline %s, read deadline %s, write deadline %s, want %s",
							admission.deadline.Sub(started), response.readDeadline.Sub(started), response.writeDeadline.Sub(started), wantDeadline.Sub(started))
					}
				}
			})
		})
	}
}

func TestNativeDispatchChallengeAndTransportDeadlines(t *testing.T) {
	for _, tc := range []struct {
		name           string
		challengeAfter time.Duration
		wantElapsed    time.Duration
		accepted       bool
		complete       bool
	}{
		{name: "challenge accepted just before eighteen seconds", challengeAfter: 17999 * time.Millisecond,
			wantElapsed: 19999 * time.Millisecond, accepted: true, complete: true},
		{name: "missing challenge cancels at eighteen seconds", wantElapsed: 18 * time.Second},
		{name: "challenge at eighteen seconds is rejected", challengeAfter: 18 * time.Second, wantElapsed: 18 * time.Second},
		{name: "closing expires three seconds after challenge", challengeAfter: 17 * time.Second, wantElapsed: 20 * time.Second, accepted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				endpoint := nativeDeadlineTestEndpoint()
				signer, verifier, op, proof := nativeDispatchTestProof(t, endpoint)
				calls := 0
				transport := nativeDeadlineTransport(func(r *http.Request) (*http.Response, error) {
					calls++
					defer r.Body.Close()
					if deadline, ok := r.Context().Deadline(); !ok || deadline.Sub(started) != 21*time.Second {
						t.Fatalf("native transport deadline %s, want 21s", deadline.Sub(started))
					}
					trace := httptrace.ContextClientTrace(r.Context())
					var challengeErr error
					if tc.challengeAfter != 0 {
						time.Sleep(tc.challengeAfter)
						challengeErr = trace.Got1xxResponse(http.StatusEarlyHints,
							textproto.MIMEHeader{nativeWorkloadChallengeHeader: {nativeDispatchTestNonce}})
					} else {
						<-r.Context().Done()
						challengeErr = r.Context().Err()
					}
					if (challengeErr == nil) != tc.accepted {
						t.Fatalf("unexpected challenge result %v", challengeErr)
					}
					compact, bodyErr := io.ReadAll(r.Body)
					if !tc.accepted {
						if len(compact) != 0 || bodyErr == nil {
							t.Fatal("client sent a closing proof without a timely challenge")
						}
						return nil, challengeErr
					}
					final, err := verifier.Verify(time.Now(), string(compact), op.Token)
					if bodyErr != nil || err != nil || final.Deadline.Sub(final.StartedAt) != 3*time.Second {
						t.Fatal("client did not send a valid three-second closing proof")
					}
					trace.WroteRequest(httptrace.WroteRequestInfo{})
					if !tc.complete {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					time.Sleep(2 * time.Second)
					w := httptest.NewRecorder()
					writeNativeDispatchTestReceipt(t, w, final.AttemptID)
					return w.Result(), nil
				})
				client := &Client{endpoint: endpoint, origin: url.URL{Scheme: "https", Host: "guard.test"},
					http: &http.Client{}, native: &http.Client{Transport: transport, Timeout: NativeWorkloadTimeout}}
				values, err := client.DispatchNativeWorkload(t.Context(), op, proof, []byte(dispatchTestBearer), signer)
				if time.Since(started) != tc.wantElapsed || calls != 1 {
					t.Fatalf("dispatch returned after %s, want %s, with %d transport calls", time.Since(started), tc.wantElapsed, calls)
				}
				if tc.complete {
					if err != nil || !slices.Equal(values, []string{"selected", "second"}) {
						t.Fatalf("valid challenge and receipt failed: %v", err)
					}
				} else if values != nil || err != vaultkv.ErrUnavailable {
					t.Fatalf("expired dispatch returned %d values and error %v", len(values), err)
				}
			})
		})
	}
}

func nativeDeadlineTestEndpoint() vaultkv.Endpoint {
	return vaultkv.Endpoint{Origin: "https://bao.test", Namespace: "tenant/iori", KVMount: "kv", AuthMode: vaultkv.AuthProtectedOAuth}
}

type nativeDeadlineAuthority struct {
	Authority
	authenticate     func(context.Context, string) (access.Actor, error)
	issuer, audience string
}

func (a *nativeDeadlineAuthority) Authenticate(ctx context.Context, bearer string) (access.Actor, error) {
	return a.authenticate(ctx, bearer)
}

func (a *nativeDeadlineAuthority) Issuer() string   { return a.issuer }
func (a *nativeDeadlineAuthority) Audience() string { return a.audience }

type nativeDeadlineTransport func(*http.Request) (*http.Response, error)

func (fn nativeDeadlineTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }
