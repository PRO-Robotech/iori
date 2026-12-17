// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

const nativeDispatchTestNonce = "831c39d8-f8c9-447e-990c-679c68521944"

func TestNativeDispatchSignsClosingProofAfterOpeningExpires(t *testing.T) {
	type exchange struct {
		verifier *workloadgrant.Verifier
		token    vaultgrant.ProtectedToken
		deadline time.Time
	}
	in := make(chan exchange, 1)
	tlsConfig := dispatchTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
		f := <-in
		if !enableNativeDispatchTestDuplex(t, w) {
			return
		}
		if r.Method != http.MethodPost || r.Proto != "HTTP/1.1" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
			r.URL.RequestURI() != "/v1/kv/data/db/entry?version=17" ||
			r.Header.Get(TokenHeader) != "Bearer "+dispatchTestBearer ||
			r.Header.Get(NamespaceHeader) != "installation/iori" || r.Header.Get("Accept") != "application/json" ||
			r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Content-Type") != "application/jose" ||
			r.Header.Get("Expect") != "" || r.ContentLength != -1 || !slices.Equal(r.TransferEncoding, []string{"chunked"}) {
			t.Error("unexpected native dispatch request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		open, err := f.verifier.VerifyObservation(time.Now(), r.Header.Get(ProofHeader), f.token)
		if err != nil {
			t.Errorf("opening proof: %v", err)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		timer := time.NewTimer(time.Until(open.Deadline.Add(10 * time.Millisecond)))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
		challengedAt := time.Now()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		writeNativeDispatchTestChallenge(w, http.StatusEarlyHints, nativeDispatchTestNonce)
		compact, err := io.ReadAll(io.LimitReader(r.Body, workloadgrant.MaxProofBytes+1))
		if err != nil {
			t.Errorf("read closing proof: %v", err)
			return
		}
		final, err := f.verifier.Verify(time.Now(), string(compact), f.token)
		if err != nil {
			t.Errorf("closing proof: %v", err)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if final.AttemptID != nativeDispatchTestNonce || final.StartedAt.Before(challengedAt.Truncate(time.Millisecond)) ||
			!final.StartedAt.After(open.Deadline) || !final.Deadline.Equal(f.deadline.Truncate(time.Millisecond)) ||
			final.Approval != open.Approval || final.Endpoint != open.Endpoint || final.Reference != open.Reference ||
			!slices.Equal(final.Keys, open.Keys) || final.Token != open.Token {
			t.Error("closing proof did not bind the challenge, unchanged operation and short window")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeNativeDispatchTestReceipt(t, w, final.AttemptID)
	})
	client, err := NewClient(tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	if client.http.Timeout > vaultkv.MaxOperationTime || client.native.Timeout != NativeWorkloadTimeout || client.native.Transport == client.http.Transport {
		t.Fatal("native dispatch changed the ordinary client timeout or shares its transport")
	}
	signer, verifier, op, proof := nativeDispatchTestProof(t, tlsConfig.Endpoint)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	in <- exchange{verifier: verifier, token: op.Token, deadline: deadline}
	values, err := client.DispatchNativeWorkload(ctx, op, proof, []byte(dispatchTestBearer), signer)
	if err != nil || !slices.Equal(values, []string{"selected", "second"}) {
		t.Fatalf("native dispatch returned values=%d, err=%v", len(values), err)
	}
}

func TestNativeDispatchRejectsMalformedExchanges(t *testing.T) {
	for _, tc := range []struct {
		name          string
		information   int
		challenges    []string
		extraHeader   bool
		repeat        bool
		consume       bool
		finalStatus   int
		receipt       string
		traceObserver bool
		want          error
	}{
		{name: "early unauthorized", finalStatus: http.StatusUnauthorized, want: access.ErrUnauthenticated},
		{name: "early unbound success", receipt: nativeDispatchTestNonce, want: vaultkv.ErrUnavailable},
		{name: "redirect", finalStatus: http.StatusSeeOther, want: vaultkv.ErrUnavailable},
		{name: "wrong informational status", information: http.StatusProcessing, challenges: []string{nativeDispatchTestNonce}, consume: true, receipt: nativeDispatchTestNonce, want: vaultkv.ErrUnavailable},
		{name: "missing nonce", information: http.StatusEarlyHints, want: vaultkv.ErrUnavailable},
		{name: "invalid nonce despite inherited trace", information: http.StatusEarlyHints, challenges: []string{"not-a-uuid"}, traceObserver: true, want: vaultkv.ErrUnavailable},
		{name: "opening attempt reused", information: http.StatusEarlyHints, challenges: []string{dispatchTestAttempt}, want: vaultkv.ErrUnavailable},
		{name: "duplicate nonce header", information: http.StatusEarlyHints, challenges: []string{nativeDispatchTestNonce, nativeDispatchTestNonce}, consume: true, receipt: nativeDispatchTestNonce, want: vaultkv.ErrUnavailable},
		{name: "unexpected interim header", information: http.StatusEarlyHints, challenges: []string{nativeDispatchTestNonce}, extraHeader: true, consume: true, receipt: nativeDispatchTestNonce, want: vaultkv.ErrUnavailable},
		{name: "second challenge frame", information: http.StatusEarlyHints, challenges: []string{nativeDispatchTestNonce}, repeat: true, consume: true, receipt: nativeDispatchTestNonce, want: vaultkv.ErrUnavailable},
		{name: "receipt uses opening attempt", information: http.StatusEarlyHints, challenges: []string{nativeDispatchTestNonce}, consume: true, receipt: dispatchTestAttempt, want: vaultkv.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			tlsConfig := dispatchTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) != 1 || !enableNativeDispatchTestDuplex(t, w) {
					return
				}
				if tc.information != 0 {
					if tc.extraHeader {
						w.Header().Set("Link", "</unexpected>; rel=preload")
					}
					writeNativeDispatchTestChallenge(w, tc.information, tc.challenges...)
					w.Header().Del("Link")
				}
				if tc.repeat {
					writeNativeDispatchTestChallenge(w, http.StatusEarlyHints, nativeDispatchTestNonce)
				}
				if tc.consume {
					_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, workloadgrant.MaxProofBytes+1))
				}
				switch {
				case tc.finalStatus == http.StatusSeeOther:
					http.Redirect(w, r, "/unexpected", tc.finalStatus)
				case tc.finalStatus != 0:
					w.WriteHeader(tc.finalStatus)
				case tc.receipt != "":
					writeNativeDispatchTestReceipt(t, w, tc.receipt)
				}
			})
			client, err := NewClient(tlsConfig)
			if err != nil {
				t.Fatal(err)
			}
			signer, _, op, proof := nativeDispatchTestProof(t, tlsConfig.Endpoint)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if tc.traceObserver {
				ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{Got1xxResponse: func(int, textproto.MIMEHeader) error { return nil }})
			}
			values, err := client.DispatchNativeWorkload(ctx, op, proof, []byte(dispatchTestBearer), signer)
			if values != nil || err != tc.want || calls.Load() != 1 {
				t.Fatalf("native dispatch returned values=%d, err=%v, calls=%d", len(values), err, calls.Load())
			}
		})
	}
}

func TestNativeDispatchCancellationSendsNoBodyBeforeChallenge(t *testing.T) {
	opened := make(chan struct{})
	bodyLength := make(chan int, 1)
	tlsConfig := dispatchTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
		if !enableNativeDispatchTestDuplex(t, w) {
			return
		}
		close(opened)
		raw, _ := io.ReadAll(io.LimitReader(r.Body, workloadgrant.MaxProofBytes+1))
		bodyLength <- len(raw)
	})
	client, err := NewClient(tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	signer, _, op, proof := nativeDispatchTestProof(t, tlsConfig.Endpoint)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := client.DispatchNativeWorkload(ctx, op, proof, []byte(dispatchTestBearer), signer)
		done <- err
	}()
	select {
	case <-opened:
		cancel()
	case <-ctx.Done():
		t.Fatal("request headers did not reach the guard before streaming the body")
	}
	select {
	case n := <-bodyLength:
		if n != 0 {
			t.Fatalf("client sent %d bytes before receiving a challenge", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("guard's body read did not stop after cancellation")
	}
	select {
	case err := <-done:
		if err != vaultkv.ErrUnavailable {
			t.Fatalf("dispatch cancellation returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("client did not exit after cancellation")
	}
}

func TestNativeDispatchKeepsOpeningProofOnThePinnedGuard(t *testing.T) {
	var calls atomic.Int32
	tlsConfig := dispatchTestTLS(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		if enableNativeDispatchTestDuplex(t, w) {
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	tlsConfig.PeerURI += "-foreign"
	client, err := NewClient(tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	signer, _, op, proof := nativeDispatchTestProof(t, tlsConfig.Endpoint)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if values, err := client.DispatchNativeWorkload(ctx, op, proof, []byte(dispatchTestBearer), signer); values != nil || err != vaultkv.ErrUnavailable || calls.Load() != 0 {
		t.Fatalf("wrong guard URI returned values=%d, err=%v, calls=%d", len(values), err, calls.Load())
	}
}

func TestNativeDispatchClosingDeadlineBoundsReceipt(t *testing.T) {
	closed := make(chan struct{})
	tlsConfig := dispatchTestTLS(t, func(w http.ResponseWriter, r *http.Request) {
		if !enableNativeDispatchTestDuplex(t, w) {
			return
		}
		writeNativeDispatchTestChallenge(w, http.StatusEarlyHints, nativeDispatchTestNonce)
		if n, err := io.Copy(io.Discard, io.LimitReader(r.Body, workloadgrant.MaxProofBytes+1)); err != nil || n == 0 {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := http.NewResponseController(w).Flush(); err != nil {
			return
		}
		close(closed)
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			t.Error("client did not cancel the response at the closing deadline")
		}
	})
	client, err := NewClient(tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	signer, _, op, proof := nativeDispatchTestProof(t, tlsConfig.Endpoint)
	// Make the credential the limiting deadline after the opening proof expires.
	op.Token.Actor.ExpiresAt = op.Deadline.Add(100 * time.Millisecond)
	proof, err = signer.SignObservation(time.Now(), op)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	values, err := client.DispatchNativeWorkload(ctx, op, proof, []byte(dispatchTestBearer), signer)
	if values != nil || err != vaultkv.ErrUnavailable || ctx.Err() != nil {
		t.Fatalf("read past the closing deadline returned values=%d, err=%v, parent=%v", len(values), err, ctx.Err())
	}
	select {
	case <-closed:
		if time.Now().Before(op.Token.Actor.ExpiresAt) {
			t.Fatal("native response exited before the closing deadline")
		}
	default:
		t.Fatal("test did not reach the closing receipt phase")
	}
}

func enableNativeDispatchTestDuplex(t *testing.T, w http.ResponseWriter) bool {
	t.Helper()
	if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
		t.Errorf("enable full duplex: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return false
	}
	return true
}

func writeNativeDispatchTestChallenge(w http.ResponseWriter, status int, challenges ...string) {
	for _, challenge := range challenges {
		w.Header().Add(nativeWorkloadChallengeHeader, challenge)
	}
	w.WriteHeader(status)
	w.Header().Del(nativeWorkloadChallengeHeader)
}

func writeNativeDispatchTestReceipt(t *testing.T, w http.ResponseWriter, challenge string) {
	t.Helper()
	raw, err := json.Marshal(workloadReceipt{Version: WireVersion, AttemptID: challenge, VaultVersion: "17", Values: []string{"selected", "second"}})
	if err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	encoded, err := jcs.Transform(raw)
	if err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(encoded)
}

func nativeDispatchTestProof(t *testing.T, endpoint vaultkv.Endpoint) (*workloadgrant.Signer, *workloadgrant.Verifier, workloadgrant.Request, string) {
	t.Helper()
	cfg := workloadgrant.Config{InstallationID: "installation", ClusterID: "cluster-1", ProfileID: "profile-a",
		ProfileDigest: nativeTestDigest("a"), Audience: "https://guard.test", OAuthIssuer: "https://kaname.test",
		VaultAudience: "https://vault.test", Endpoint: endpoint}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := workloadgrant.NewSigner(cfg, vaultgrant.SigningKey{Issuer: "delivery", KeyID: "native-key", Key: private})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := workloadgrant.NewVerifier(cfg, vaultgrant.RoleKey{Issuer: "delivery", KeyID: "native-key", Key: public})
	if err != nil {
		t.Fatal(err)
	}
	approval := nativeTestApproval(cfg)
	now := time.Now().Truncate(time.Millisecond)
	op := workloadgrant.Request{
		AttemptID: dispatchTestAttempt, StartedAt: now, Deadline: now.Add(400 * time.Millisecond),
		Approval: approval, Endpoint: endpoint, Reference: workloaddelivery.Reference{Path: "kv/data/db/entry", Version: "17"},
		Keys: []string{"password", "user"}, Token: vaultgrant.ProtectedToken{
			Actor: access.Actor{SubjectID: "service_account:" + approval.ServiceAccountID, ClientID: approval.ClientID,
				AccountID: approval.Scope.AccountID, ExpiresAt: now.Add(time.Minute)},
			Issuer: cfg.OAuthIssuer, Audience: cfg.VaultAudience, Digest: sha256.Sum256([]byte(dispatchTestBearer)),
		},
	}
	proof, err := signer.SignObservation(now, op)
	if err != nil {
		t.Fatal(err)
	}
	return signer, verifier, op, proof
}
