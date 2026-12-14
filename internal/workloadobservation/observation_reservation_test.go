// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type observationConfirmationFunc func(context.Context, walauthority.ObservationWindow, walauthority.ObservationClaim) error

func (f observationConfirmationFunc) Confirm(ctx context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
	return f(ctx, window, claim)
}

type observationAcceptanceFunc func(context.Context, walauthority.ObservationWindow, walauthority.ObservationClaim) error

func (f observationAcceptanceFunc) AcceptConfirmation(ctx context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
	return f(ctx, window, claim)
}

func reservationOpening(t *testing.T, f openingFixture, step uint16) (string, VerifiedObservationOpening) {
	t.Helper()
	token := f.sign(t, step)
	opening, err := f.verifier.Verify(f.journal.now, token, f.signers[step-1].owner, step, f.selectors[step-1])
	if err != nil {
		t.Fatal(err)
	}
	return token, opening
}

func TestObservationReservationRequiresConfirmedExactClaim(t *testing.T) {
	f := newOpeningFixture(t)
	_, opening := reservationOpening(t, f, 1)
	now := f.journal.now
	foreignConfig := f.config
	foreignConfig.Issuer = "spiffe://site.test/foreign-issuer"
	foreignSigner, err := NewObservationOpeningSigner(foreignConfig, f.key)
	if err != nil {
		t.Fatal(err)
	}
	foreignVerifier, err := NewObservationOpeningVerifier(foreignConfig, f.key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	foreignCompact, err := foreignSigner.Sign(now, f.observation, 1)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := foreignVerifier.Verify(now, foreignCompact, opening.owner, 1, opening.selector)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []VerifiedObservationOpening{{}, foreign} {
		reserved, signed, err := f.signer.ClaimAndSign(t.Context(), f, now, invalid, nil)
		if err != ErrObservationReservation || signed != "" || reserved != (ReservedObservationStep{}) || f.journal.calls != 0 {
			t.Fatalf("invalid opening reached CAS or produced a reservation: %v", err)
		}
	}
	f.journal.err = walauthority.ErrObservationUnavailable
	reserved, signed, err := f.signer.ClaimAndSign(t.Context(), f, now, opening, nil)
	if err != f.journal.err || signed != "" || reserved != (ReservedObservationStep{}) || f.journal.calls != 1 {
		t.Fatalf("unconfirmed claim produced a reservation: %v", err)
	}
	f.journal.err = nil
	f.journal.now = now.Add(731 * time.Nanosecond)
	reserved, signed, err = f.signer.ClaimAndSign(t.Context(), f, now, opening, nil)
	if err != nil || signed == "" || reserved.Claim.ClaimedAt.Nanosecond()%1_000_000 != 731 || f.journal.calls != 2 {
		t.Fatalf("confirmed native claim was not signed with its exact time: %v", err)
	}
	verified, err := f.verifier.VerifyReservation(f.journal.now, signed, opening)
	if err != nil || verified != reserved {
		t.Fatalf("typed reservation changed during verification: %v", err)
	}
	for _, invalidTime := range []time.Time{now, f.deadline} {
		if _, err := f.verifier.VerifyReservation(invalidTime, signed, opening); err != ErrObservationReservation {
			t.Fatalf("accepted future or expired reservation: %v", err)
		}
	}
}

func TestObservationReservationRejectsOtherOpeningAndProofTypes(t *testing.T) {
	f := newOpeningFixture(t)
	compact, opening := reservationOpening(t, f, 1)
	_, otherStep := reservationOpening(t, f, 2)
	_, signed, err := f.signer.ClaimAndSign(t.Context(), f, f.journal.now, opening, nil)
	if err != nil {
		t.Fatal(err)
	}
	other := opening
	other.witness.Compact[0] ^= 1
	otherWindow := opening
	otherWindow.bound.window.ID = uuid.New()
	for _, invalid := range []VerifiedObservationOpening{{}, otherStep, other, otherWindow} {
		if _, err := f.verifier.VerifyReservation(f.journal.now, signed, invalid); err != ErrObservationReservation {
			t.Fatalf("accepted a different verified opening: %v", err)
		}
	}
	if _, err := f.verifier.VerifyReservation(f.journal.now, compact, opening); err != ErrObservationReservation {
		t.Fatalf("accepted the opening JWS as a reservation: %v", err)
	}
	if _, err := f.verifier.Verify(f.journal.now, signed, opening.owner, opening.step, opening.selector); err != ErrObservationOpening {
		t.Fatalf("accepted the reservation JWS as an opening: %v", err)
	}

	parts := strings.Split(signed, ".")
	header, err := ownerReceiptSegment(ownerReceiptHeader{"Ed25519", f.config.KeyID, ownerReceiptType})
	if err != nil {
		t.Fatal(err)
	}
	input := header + "." + parts[1]
	competingType := input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.key, []byte(input)))
	if _, err := f.verifier.VerifyReservation(f.journal.now, competingType, opening); err != ErrObservationReservation {
		t.Fatalf("accepted a result-receipt type signed by the same key: %v", err)
	}
}

func TestObservationReservationRejectsAlteredClaims(t *testing.T) {
	f := newOpeningFixture(t)
	_, opening := reservationOpening(t, f, 1)
	f.journal.now = f.journal.now.Add(time.Millisecond + 731*time.Nanosecond)
	_, signed, err := f.signer.ClaimAndSign(t.Context(), f, f.journal.now, opening, nil)
	if err != nil {
		t.Fatal(err)
	}
	var claims observationReservationClaims
	proof, ok := jwsv1.DecodeBounded(signed, observationReservationType, maxObservationReservationSize, &claims)
	if !ok {
		t.Fatal("could not decode fixture")
	}
	encoding := base64.RawURLEncoding
	header := strings.Split(signed, ".")[0]
	for _, tt := range []struct {
		name      string
		change    func(*observationReservationClaims)
		signAgain bool
	}{
		{"issuer", func(c *observationReservationClaims) { c.Issuer = "spiffe://site.test/foreign-issuer" }, true},
		{"recipient", func(c *observationReservationClaims) { c.Recipient = "spiffe://site.test/foreign-owner" }, true},
		{"role", func(c *observationReservationClaims) { c.Role = ReceiptPlanRole }, true},
		{"step", func(c *observationReservationClaims) { c.Step++ }, true},
		{"selector", func(c *observationReservationClaims) { c.SelectorDigest = receiptTestDigest("f") }, true},
		{"opening digest", func(c *observationReservationClaims) { c.OpeningDigest = receiptTestDigest("f") }, true},
		{"scope digest", func(c *observationReservationClaims) { c.ScopeDigest = receiptTestDigest("f") }, true},
		{"window ID", func(c *observationReservationClaims) { c.WindowID = uuid.NewString() }, true},
		{"deadline", func(c *observationReservationClaims) { c.DeadlineMS-- }, true},
		{"nonce", func(c *observationReservationClaims) { c.ClaimNonce = uuid.NewString() }, false},
		{"binding", func(c *observationReservationClaims) { c.ClaimBinding = receiptTestDigest("f") }, true},
		{"claim time", func(c *observationReservationClaims) {
			c.ClaimedAt = f.journal.now.Add(-time.Nanosecond).UTC().Format(time.RFC3339Nano)
		}, true},
		{"noncanonical claim time", func(c *observationReservationClaims) { c.ClaimedAt = strings.Replace(c.ClaimedAt, "Z", "+00:00", 1) }, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changed := claims
			tt.change(&changed)
			body, err := ownerReceiptSegment(changed)
			if err != nil {
				t.Fatal(err)
			}
			input := header + "." + body
			signature := proof.Signature
			if tt.signAgain {
				signature = ed25519.Sign(f.key, []byte(input))
			}
			compact := input + "." + encoding.EncodeToString(signature)
			if _, err := f.verifier.VerifyReservation(f.journal.now, compact, opening); err != ErrObservationReservation {
				t.Fatalf("accepted altered reservation: %v", err)
			}
		})
	}
}

func TestObservationReservationConfirmsExactClaimOnce(t *testing.T) {
	f := newOpeningFixture(t)
	compact, opening := reservationOpening(t, f, 1)
	reserved, signed, err := f.signer.ClaimAndSign(t.Context(), f, f.journal.now, opening, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	confirm := observationConfirmationFunc(func(ctx context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
		calls++
		deadline, ok := ctx.Deadline()
		if !ok || !deadline.Equal(opening.Deadline()) || window != opening.bound.window || claim != reserved.Claim {
			t.Fatal("confirmation CAS did not receive the exact window, reservation and deadline")
		}
		if calls == 1 {
			return nil
		}
		return walauthority.ErrObservationConflict
	})
	if err := f.verifier.ConfirmReservation(t.Context(), confirm, f.journal.now, compact, opening); err != ErrObservationReservation || calls != 0 {
		t.Fatalf("invalid reservation reached confirmation CAS: calls=%d, err=%v", calls, err)
	}
	if err := f.verifier.ConfirmReservation(t.Context(), confirm, f.journal.now, signed, opening); err != nil || calls != 1 {
		t.Fatalf("valid reservation did not receive confirmation: calls=%d, err=%v", calls, err)
	}
	if err := f.verifier.ConfirmReservation(t.Context(), confirm, f.journal.now, signed, opening); err != walauthority.ErrObservationConflict || calls != 2 {
		t.Fatalf("replay of confirmed reservation lost the journal verdict: calls=%d, err=%v", calls, err)
	}
}

func TestObservationReservationAcceptsOnlyTheSameLiveClaim(t *testing.T) {
	f := newOpeningFixture(t)
	_, opening := reservationOpening(t, f, 1)
	_, wrong := reservationOpening(t, f, 2)
	reserved, signed, err := f.signer.ClaimAndSign(t.Context(), f, f.journal.now, opening, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	accept := observationAcceptanceFunc(func(ctx context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
		calls++
		deadline, ok := ctx.Deadline()
		if !ok || !deadline.Equal(opening.Deadline()) || window != opening.bound.window || claim != reserved.Claim {
			t.Fatal("acceptance CAS did not receive the exact reserved claim, window and deadline")
		}
		if calls == 1 {
			return nil
		}
		return walauthority.ErrObservationConflict
	})
	if err := f.verifier.AcceptReservation(t.Context(), accept, f.journal.now, signed, wrong); err != ErrObservationReservation || calls != 0 {
		t.Fatalf("another opening reached acceptance CAS: calls=%d, err=%v", calls, err)
	}
	if err := f.verifier.AcceptReservation(t.Context(), accept, opening.Deadline(), signed, opening); err != ErrObservationReservation || calls != 0 {
		t.Fatalf("expired reservation reached acceptance CAS: calls=%d, err=%v", calls, err)
	}
	if err := f.verifier.AcceptReservation(t.Context(), accept, f.journal.now, signed, opening); err != nil || calls != 1 {
		t.Fatalf("valid reservation did not reach acceptance CAS: calls=%d, err=%v", calls, err)
	}
	if err := f.verifier.AcceptReservation(t.Context(), accept, f.journal.now, signed, opening); err != walauthority.ErrObservationConflict || calls != 2 {
		t.Fatalf("replay of accepted reservation lost the journal verdict: calls=%d, err=%v", calls, err)
	}
}
