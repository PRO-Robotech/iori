// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type openingFixture struct {
	*guardCoordinatorFixture
	observation GuardObservation
	config      ObservationOpeningTrust
	key         ed25519.PrivateKey
	signer      *ObservationOpeningSigner
	verifier    *ObservationOpeningVerifier
}

func newOpeningFixture(t *testing.T) openingFixture {
	t.Helper()
	f, c, req := newGuardCoordinatorFixture(t)
	f.window.AdmissionRevision = 1<<60 + 3
	f.window.LeaseID = 1<<60 + 5
	f.target.Target.Generation = 1<<60 + 7
	req.Approval.Scope.AssignmentGeneration = strconv.FormatInt(f.target.Target.Generation, 10)
	observation, err := c.Begin(t.Context(), req, receiptTestDigest("d"))
	if err != nil {
		t.Fatal(err)
	}
	target := observation.Bound().Target()
	config := ObservationOpeningTrust{
		Graph: f.ObservationGraph, Issuer: "spiffe://site.test/iori-observation", KeyID: "opening-key",
		Authority: f.window.Authority, Scope: ObservationOpeningScopePin{
			Address: target.Scope.Address, ClusterID: target.ClusterID, ControllerID: target.ControllerID,
			WorkloadTargetID: target.WorkloadTargetID, ComponentID: target.ComponentID,
		},
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{90}, ed25519.SeedSize))
	signer, err := NewObservationOpeningSigner(config, key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewObservationOpeningVerifier(config, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return openingFixture{guardCoordinatorFixture: f, observation: observation, config: config, key: key, signer: signer, verifier: verifier}
}

func (f openingFixture) sign(t *testing.T, step uint16) string {
	t.Helper()
	result, err := f.signer.Sign(f.journal.now, f.observation, step)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestObservationOpeningRoundTripsBoundJournalAndStep(t *testing.T) {
	f := newOpeningFixture(t)
	compact := f.sign(t, 1)
	owner := f.signers[0].owner
	verified, err := f.verifier.Verify(f.journal.now, compact, owner, 1, f.selectors[0])
	if err != nil {
		t.Fatal(err)
	}
	wantWindow := f.observation.bound.window
	wantWindow.Deadline = wantWindow.Deadline.UTC()
	if verified.Target() != f.observation.Bound().Target() || verified.bound.window != wantWindow ||
		!verified.Deadline().Equal(f.deadline) {
		t.Fatal("opening lost its full native window or target")
	}
	f.journal.now = f.journal.now.Add(time.Millisecond)
	reserved, err := verified.Claim(t.Context(), f, f.journal.now, nil)
	if err != nil || reserved.Slot.Owner != owner || reserved.Claim.Step != 1 || reserved.Slot.SelectorDigest != f.selectors[0] {
		t.Fatalf("opening did not reserve its exact proof-bound step: %v", err)
	}
	result := OwnerReceipt{Slot: reserved.Slot, ResultDigest: receiptTestDigest("d"), MeasuredAt: f.journal.now}
	signed, err := f.signers[0].Sign(f.journal.now, result)
	if err != nil {
		t.Fatal(err)
	}
	outcome := ObservationOutcome{Claim: reserved.Claim, ResultDigest: result.ResultDigest, MeasuredAt: result.MeasuredAt, Receipt: signed}
	if err := verified.VerifyOutcome(f.journal.now, outcome); err != nil {
		t.Fatalf("verified effect rejected the authentic outcome: %v", err)
	}
	outcome.ResultDigest = receiptTestDigest("e")
	if err := verified.VerifyOutcome(f.journal.now, outcome); err != ErrOwnerReceipt {
		t.Fatalf("verified effect accepted modified physical metadata: %v", err)
	}
	zero := VerifiedObservationOpening{}
	if reserved, err := zero.Claim(t.Context(), f, f.journal.now, nil); reserved != (ReservedObservationStep{}) ||
		err != walauthority.ErrObservationInvalid {
		t.Fatalf("empty opening permitted a claim: %v", err)
	}
	for _, input := range []GuardObservation{{}, {bound: f.observation.bound}} {
		if result, err := f.signer.Sign(f.journal.now, input, 1); result != "" || err != ErrObservationOpening {
			t.Fatalf("issuer signed a window without a successful Begin: %v", err)
		}
	}
	invalidWindow := f.observation
	invalidWindow.bound.window.Deadline = invalidWindow.bound.window.Deadline.Add(time.Nanosecond)
	if result, err := f.signer.Sign(f.journal.now, invalidWindow, 1); result != "" || err != ErrObservationOpening {
		t.Fatalf("issuer signed a truncated window deadline: %v", err)
	}
}

func TestObservationOpeningRejectsDifferentRecipientStepSelectorAndTrust(t *testing.T) {
	f := newOpeningFixture(t)
	now := f.journal.now
	token := f.sign(t, 1)
	owner := f.signers[0].owner
	foreignRole := owner
	foreignRole.Role = ReceiptPlanRole
	foreignPeer := owner
	foreignPeer.Identity = "spiffe://site.test/another-owner"
	for _, tt := range []struct {
		name     string
		now      time.Time
		owner    ReceiptOwner
		step     uint16
		selector string
	}{
		{"expired", f.deadline, owner, 1, f.selectors[0]},
		{"future opening", now.Add(-time.Nanosecond), owner, 1, f.selectors[0]},
		{"wrong role", now, foreignRole, 1, f.selectors[0]},
		{"wrong peer", now, foreignPeer, 1, f.selectors[0]},
		{"another installed step", now, f.signers[1].owner, 2, f.selectors[1]},
		{"wrong selector", now, owner, 1, f.selectors[1]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := f.verifier.Verify(tt.now, token, tt.owner, tt.step, tt.selector); err != ErrObservationOpening {
				t.Fatalf("wrong step binding accepted: %v", err)
			}
		})
	}
	for _, tt := range []struct {
		name   string
		change func(*ObservationOpeningTrust)
	}{
		{"foreign issuer", func(c *ObservationOpeningTrust) { c.Issuer = "spiffe://site.test/alternate-issuer" }},
		{"foreign key id", func(c *ObservationOpeningTrust) { c.KeyID = "alternate-key" }},
		{"foreign account", func(c *ObservationOpeningTrust) { c.Scope.Address.AccountID = "account-b" }},
		{"foreign WAL authority", func(c *ObservationOpeningTrust) { c.Authority[0] ^= 1 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := f.config
			tt.change(&config)
			verifier, err := NewObservationOpeningVerifier(config, f.key.Public().(ed25519.PublicKey))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifier.Verify(now, token, owner, 1, f.selectors[0]); err != ErrObservationOpening {
				t.Fatalf("opening accepted by foreign trust: %v", err)
			}
		})
	}
	ownerKey := f.signers[0].key
	if _, err := NewObservationOpeningSigner(f.config, ownerKey); err != ErrObservationOpeningKey {
		t.Fatalf("opening issuer accepted owner signing key: %v", err)
	}
	if _, err := NewObservationOpeningVerifier(f.config, ownerKey.Public().(ed25519.PublicKey)); err != ErrObservationOpeningKey {
		t.Fatalf("opening verifier accepted owner signing key: %v", err)
	}
	foreignKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{91}, ed25519.SeedSize))
	verifier, err := NewObservationOpeningVerifier(f.config, foreignKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(now, token, owner, 1, f.selectors[0]); err != ErrObservationOpening {
		t.Fatalf("opening accepted a different public key with the same key ID: %v", err)
	}
}

func TestObservationOpeningRejectsAlteredScopeAndWindow(t *testing.T) {
	f := newOpeningFixture(t)
	token := f.sign(t, 1)
	owner := f.signers[0].owner
	var claims observationOpeningClaims
	decoded, ok := jwsv1.DecodeBounded(token, observationOpeningType, maxObservationOpeningSize, &claims)
	if !ok {
		t.Fatal("could not decode fixture")
	}
	encoding := base64.RawURLEncoding
	parts := strings.Split(token, ".")
	foreignHeader, err := ownerReceiptSegment(ownerReceiptHeader{"Ed25519", f.config.KeyID, ownerReceiptType})
	if err != nil {
		t.Fatal(err)
	}
	foreignInput := foreignHeader + "." + parts[1]
	foreignType := foreignInput + "." + encoding.EncodeToString(ed25519.Sign(f.key, []byte(foreignInput)))
	if _, err := f.verifier.Verify(f.journal.now, foreignType, owner, 1, f.selectors[0]); err != ErrObservationOpening {
		t.Fatalf("opening accepted a different signature type: %v", err)
	}
	for _, tt := range []struct {
		name      string
		change    func(*observationOpeningClaims)
		signAgain bool
	}{
		{"graph digest", func(c *observationOpeningClaims) { c.GraphDigest = receiptTestDigest("1") }, true},
		{"opening digest", func(c *observationOpeningClaims) { c.Window.ScopeDigest = receiptTestDigest("1") }, true},
		{"foreign installation", func(c *observationOpeningClaims) { c.Installation = "installation-b" }, true},
		{"foreign coordinator", func(c *observationOpeningClaims) { c.Coordinator = "spiffe://site.test/other-guard" }, true},
		{"foreign tenant", func(c *observationOpeningClaims) { c.Target.Address.AccountID = "account-b" }, true},
		{"changed spec", func(c *observationOpeningClaims) { c.Target.SpecDigest = receiptTestDigest("1") }, true},
		{"changed profile", func(c *observationOpeningClaims) { c.Target.ProfileDigest = receiptTestDigest("1") }, true},
		{"changed proof", func(c *observationOpeningClaims) { c.ProofDigest = receiptTestDigest("1") }, true},
		{"changed request", func(c *observationOpeningClaims) { c.RequestDigest = receiptTestDigest("1") }, true},
		{"changed later selector", func(c *observationOpeningClaims) { c.Selectors[1] = receiptTestDigest("1") }, true},
		{"changed partition", func(c *observationOpeningClaims) { c.Window.Partition = receiptTestDigest("1") }, true},
		{"changed slot", func(c *observationOpeningClaims) { c.Window.Slot ^= 1 }, true},
		{"changed steps", func(c *observationOpeningClaims) { c.Window.Steps++ }, true},
		{"changed deadline", func(c *observationOpeningClaims) { c.Window.DeadlineMS-- }, true},
		{"changed window ID", func(c *observationOpeningClaims) { c.Window.ID = uuid.NewString() }, false},
		{"changed lease", func(c *observationOpeningClaims) { c.Window.LeaseID = "17" }, false},
		{"changed epoch", func(c *observationOpeningClaims) { c.Window.AdmissionRevision = "17" }, false},
		{"noncanonical epoch", func(c *observationOpeningClaims) { c.Window.AdmissionRevision = "017" }, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changed := claims
			changed.Selectors = append([]string(nil), claims.Selectors...)
			tt.change(&changed)
			body, err := ownerReceiptSegment(changed)
			if err != nil {
				t.Fatal(err)
			}
			input := parts[0] + "." + body
			signature := decoded.Signature
			if tt.signAgain {
				signature = ed25519.Sign(f.key, []byte(input))
			}
			compact := input + "." + encoding.EncodeToString(signature)
			if _, err := f.verifier.Verify(f.journal.now, compact, owner, 1, f.selectors[0]); err != ErrObservationOpening {
				t.Fatalf("changed opening accepted: %v", err)
			}
		})
	}
	for _, body := range []string{
		strings.Replace(string(decoded.Payload), `"step":1`, `"step":1,"step":1`, 1),
		strings.Replace(string(decoded.Payload), `"step":1`, `"step":1,"token":"synthetic"`, 1),
	} {
		input := parts[0] + "." + encoding.EncodeToString([]byte(body))
		compact := input + "." + encoding.EncodeToString(ed25519.Sign(f.key, []byte(input)))
		if _, err := f.verifier.Verify(f.journal.now, compact, owner, 1, f.selectors[0]); err != ErrObservationOpening {
			t.Fatalf("opening accepted noncanonical or open schema: %v", err)
		}
	}
	if _, err := f.verifier.Verify(f.journal.now, token+strings.Repeat("x", maxObservationOpeningSize), owner, 1, f.selectors[0]); err != ErrObservationOpening {
		t.Fatalf("oversize opening accepted: %v", err)
	}
}
