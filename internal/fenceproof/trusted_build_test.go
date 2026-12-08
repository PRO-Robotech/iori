// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package fenceproof_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

const (
	cutoverOwner = "workload-owner-a"
	cutoverKey   = "cutover-key-a"
	intentDigest = "sha256:e6dadca2e9facd5bd51913018aca865116b855f9f8da1316a412093447de98ae"
)

func digestOf(value string) string { return "sha256:" + strings.Repeat(value, 64) }

func cutoverIntent() fenceproof.TransitionIntent {
	return fenceproof.TransitionIntent{
		InstallationID: "install-a",
		Address: fenceproof.Address{
			AccountID: "acc_fixture", ProjectID: "prj_fixture",
			ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
		},
		PreviousPolicy:               fenceproof.TransitionPolicy{ID: "builder", Revision: "p1", Digest: digestOf("1"), Generation: 9007199254740993},
		NextPolicy:                   fenceproof.TransitionPolicy{ID: "builder", Revision: "p2", Digest: digestOf("2"), Generation: 9007199254740994},
		PreviousAssignmentGeneration: 9007199254740995,
		SuccessorGeneration:          9007199254740996,
		DesiredRevision:              9007199254740997,
		TargetsDigest:                digestOf("a"),
		ControllerSubjectID:          "controller-a",
		AssignmentOperationID:        "ior-00000000000000001",
	}
}

func TestTrustedBuildTransitionDigest(t *testing.T) {
	intent := cutoverIntent()
	if got, err := intent.Digest(); err != nil || got != intentDigest {
		t.Fatalf("canonical intent digest = %q (%v)", got, err)
	}
	for _, test := range []struct {
		name string
		edit func(*fenceproof.TransitionIntent)
	}{
		{"installation", func(i *fenceproof.TransitionIntent) { i.InstallationID = "install-b" }},
		{"account", func(i *fenceproof.TransitionIntent) { i.Address.AccountID = "acc_other" }},
		{"project", func(i *fenceproof.TransitionIntent) { i.Address.ProjectID = "prj_other" }},
		{"application", func(i *fenceproof.TransitionIntent) { i.Address.ApplicationID = "iap-00000000000000002" }},
		{"environment", func(i *fenceproof.TransitionIntent) { i.Address.EnvironmentID = "ien-00000000000000002" }},
		{"previous policy ID", func(i *fenceproof.TransitionIntent) { i.PreviousPolicy.ID = "another-builder" }},
		{"previous policy revision", func(i *fenceproof.TransitionIntent) { i.PreviousPolicy.Revision = "p0" }},
		{"previous policy digest", func(i *fenceproof.TransitionIntent) { i.PreviousPolicy.Digest = digestOf("3") }},
		{"legacy previous policy digest", func(i *fenceproof.TransitionIntent) { i.PreviousPolicy.Digest = "" }},
		{"next policy ID", func(i *fenceproof.TransitionIntent) { i.NextPolicy.ID = "another-builder" }},
		{"next policy revision", func(i *fenceproof.TransitionIntent) { i.NextPolicy.Revision = "p3" }},
		{"next policy digest", func(i *fenceproof.TransitionIntent) { i.NextPolicy.Digest = digestOf("4") }},
		{"policy generations", func(i *fenceproof.TransitionIntent) { i.PreviousPolicy.Generation++; i.NextPolicy.Generation++ }},
		{"assignment generations", func(i *fenceproof.TransitionIntent) { i.PreviousAssignmentGeneration++; i.SuccessorGeneration++ }},
		{"desired revision", func(i *fenceproof.TransitionIntent) { i.DesiredRevision++ }},
		{"target inventory", func(i *fenceproof.TransitionIntent) { i.TargetsDigest = digestOf("b") }},
		{"controller", func(i *fenceproof.TransitionIntent) { i.ControllerSubjectID = "controller-b" }},
		{"assignment operation", func(i *fenceproof.TransitionIntent) { i.AssignmentOperationID = "ior-00000000000000002" }},
		{"return to base", func(i *fenceproof.TransitionIntent) {
			i.NextPolicy = fenceproof.TransitionPolicy{Generation: i.NextPolicy.Generation}
		}},
		{"first policy", func(i *fenceproof.TransitionIntent) {
			i.PreviousPolicy = fenceproof.TransitionPolicy{}
			i.NextPolicy.Generation = 1
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := intent
			test.edit(&changed)
			if got, err := changed.Digest(); err != nil || got == intentDigest {
				t.Fatalf("modified intent digest = %q (%v)", got, err)
			}
		})
	}
	for _, test := range []struct {
		name string
		edit func(*fenceproof.TransitionIntent)
	}{
		{"policy skips epoch", func(i *fenceproof.TransitionIntent) { i.NextPolicy.Generation++ }},
		{"assignment skips generation", func(i *fenceproof.TransitionIntent) { i.SuccessorGeneration++ }},
		{"policy generation overflows", func(i *fenceproof.TransitionIntent) {
			i.PreviousPolicy.Generation, i.NextPolicy.Generation = math.MaxInt64, math.MinInt64
		}},
		{"assignment generation overflows", func(i *fenceproof.TransitionIntent) {
			i.PreviousAssignmentGeneration, i.SuccessorGeneration = math.MaxInt64, math.MinInt64
		}},
		{"protected next policy has no digest", func(i *fenceproof.TransitionIntent) { i.NextPolicy.Digest = "" }},
		{"base policy has a digest", func(i *fenceproof.TransitionIntent) { i.NextPolicy.ID, i.NextPolicy.Revision = "", "" }},
		{"noncanonical policy ID", func(i *fenceproof.TransitionIntent) { i.NextPolicy.ID = "builder~p2" }},
		{"no assignment receipt", func(i *fenceproof.TransitionIntent) { i.AssignmentOperationID = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := intent
			test.edit(&changed)
			if got, err := changed.Digest(); got != "" || !errors.Is(err, fenceproof.ErrEvidenceInvalid) {
				t.Fatalf("invalid intent digest = %q (%v)", got, err)
			}
		})
	}
}

func TestTrustedBuildTransitionEvidenceProfiles(t *testing.T) {
	intent := cutoverIntent()
	for _, kind := range []string{"workloads", "jobs"} {
		t.Run(kind, func(t *testing.T) {
			scope := fenceproof.Scope{Kind: kind, TargetID: "owner-target-a", Mechanism: "fenced_at_owner"}
			private, key, signer, verifier := cutoverKeys(t, intent.InstallationID, scope)
			now, attempt := cutoverObservation(intent, scope)
			proof, err := signer.Sign(now, intent, attempt)
			if err != nil {
				t.Fatal(err)
			}
			parts := strings.Split(proof, ".")
			if len(parts) != 3 {
				t.Fatalf("signer returned %d compact segments", len(parts))
			}
			blob, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
			if err != nil {
				t.Fatal(err)
			}
			pin, err := verifier.Verify(proof, now, intent, attempt)
			if err != nil || pin.Type != fenceproof.TransitionType || pin.TransitionDigest != intentDigest ||
				pin.Issuer != key.Issuer || pin.KeyID != key.KeyID || pin.JTI == "" ||
				pin.ClaimsDigest != sha256.Sum256(blob) || !pin.IssuedAt.Equal(now) || !pin.ExpiresAt.Equal(now.Add(5*time.Minute)) {
				t.Fatalf("verified transition = %+v (%v)", pin, err)
			}

			ordinary := newVerifier(t, key)
			check(t, ordinary, proof, now, attempt, false)
			legacySigner, err := fenceproof.NewSigner(audience, key.Issuer, key.KeyID, private, key.Scopes)
			if err != nil {
				t.Fatal(err)
			}
			legacy, err := legacySigner.Sign(now, attempt)
			if err != nil {
				t.Fatal(err)
			}
			check(t, ordinary, legacy, now, attempt, true)
			rejectTransition(t, verifier, legacy, now, intent, attempt)

			key.PublicKey = testKey(2).Public().(ed25519.PublicKey)
			unrelatedKey, err := fenceproof.NewTransitionVerifier(intent.InstallationID, audience, []fenceproof.TrustedKey{key})
			if err != nil {
				t.Fatal(err)
			}
			rejectTransition(t, unrelatedKey, proof, now, intent, attempt)
		})
	}
}

func TestTrustedBuildTransitionEvidenceRejectsChangedBinding(t *testing.T) {
	intent := cutoverIntent()
	scope := fenceproof.Scope{Kind: "workloads", TargetID: "owner-target-a", Mechanism: "fenced_at_owner"}
	private, _, signer, verifier := cutoverKeys(t, intent.InstallationID, scope)
	now, attempt := cutoverObservation(intent, scope)
	proof, err := signer.Sign(now, intent, attempt)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*fenceproof.TransitionIntent, *fenceproof.Attempt)
	}{
		{"different policy digest", func(i *fenceproof.TransitionIntent, _ *fenceproof.Attempt) { i.NextPolicy.Digest = digestOf("3") }},
		{"different assignment operation", func(i *fenceproof.TransitionIntent, _ *fenceproof.Attempt) { i.AssignmentOperationID += "a" }},
		{"different controller", func(i *fenceproof.TransitionIntent, _ *fenceproof.Attempt) { i.ControllerSubjectID += "a" }},
		{"foreign installation", func(i *fenceproof.TransitionIntent, _ *fenceproof.Attempt) { i.InstallationID = "install-b" }},
		{"different address", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) { a.Address.ProjectID = "prj_other" }},
		{"different successor generation", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) { a.Generation++ }},
		{"different desired revision", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) { a.Revision++ }},
		{"different inventory digest", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) { a.TargetsDigest = digestOf("3") }},
		{"different target", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) { a.TargetID = "owner-target-b" }},
		{"different kind", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) { a.Kind = "jobs" }},
		{"writer stopped", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) { a.Mechanism = "previous_writer_stopped" }},
		{"different checkpoint", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) { a.EvidenceRef = "checkpoint-2" }},
		{"different observation time", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) {
			a.ObservedAt = a.ObservedAt.Add(time.Millisecond)
		}},
		{"missing request time", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) { a.RequestedAt = time.Time{} }},
		{"observation precedes request", func(_ *fenceproof.TransitionIntent, a *fenceproof.Attempt) {
			a.RequestedAt = a.ObservedAt.Add(time.Millisecond)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			changedIntent, changedAttempt := intent, attempt
			test.edit(&changedIntent, &changedAttempt)
			rejectTransition(t, verifier, proof, now, changedIntent, changedAttempt)
		})
	}
	rejectTransition(t, verifier, proof, now.Add(5*time.Minute), intent, attempt)

	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("signer returned %d compact segments", len(parts))
	}
	header, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	rawClaims, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"legacy version under new purpose", func(c map[string]any) { c["sv"] = 1 }},
		{"missing transition digest", func(c map[string]any) { delete(c, "transitionDigest") }},
		{"foreign audience", func(c map[string]any) { c["aud"] = "another-audience" }},
		{"invented claim", func(c map[string]any) { c["nativeFenceVerified"] = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := decodeObject(t, rawClaims)
			test.edit(claims)
			changedProof := sign(private, string(header), canonical(t, claims))
			rejectTransition(t, verifier, changedProof, now, intent, attempt)
		})
	}
}

func TestTrustedBuildSignerRequiresBoundObservation(t *testing.T) {
	intent := cutoverIntent()
	scope := fenceproof.Scope{Kind: "jobs", TargetID: "owner-target-a", Mechanism: "fenced_at_owner"}
	_, _, signer, _ := cutoverKeys(t, intent.InstallationID, scope)
	now, attempt := cutoverObservation(intent, scope)
	for _, test := range []struct {
		name string
		edit func(*fenceproof.Attempt)
	}{
		{"different revision", func(a *fenceproof.Attempt) { a.Revision++ }},
		{"unpinned target", func(a *fenceproof.Attempt) { a.TargetID = "owner-target-b" }},
		{"missing checkpoint", func(a *fenceproof.Attempt) { a.EvidenceRef = "" }},
		{"observation before request", func(a *fenceproof.Attempt) { a.ObservedAt = a.RequestedAt.Add(-time.Millisecond) }},
		{"observation is in future", func(a *fenceproof.Attempt) { a.ObservedAt = now.Add(time.Millisecond) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := attempt
			test.edit(&changed)
			if proof, err := signer.Sign(now, intent, changed); proof != "" || !errors.Is(err, fenceproof.ErrEvidenceInvalid) {
				t.Fatalf("signer accepted unbound observation: %v", err)
			}
		})
	}
}

func TestTrustedBuildTransitionRejectsOrdinaryKeyScopes(t *testing.T) {
	private := testKey(1)
	for _, scope := range []fenceproof.Scope{
		{Kind: "routes", TargetID: "owner-target-a", Mechanism: "fenced_at_owner"},
		{Kind: "jobs", TargetID: "owner-target-a", Mechanism: "previous_writer_stopped"},
		{Kind: "workloads", Mechanism: "fenced_at_owner"},
	} {
		scopes := []fenceproof.Scope{scope}
		key := fenceproof.TrustedKey{Issuer: cutoverOwner, KeyID: cutoverKey, PublicKey: private.Public().(ed25519.PublicKey), Scopes: scopes}
		if signer, err := fenceproof.NewTransitionSigner("install-a", audience, key.Issuer, key.KeyID, private, scopes); signer != nil || err == nil {
			t.Fatalf("transition signer admitted ordinary scope %+v (%v)", scope, err)
		}
		if verifier, err := fenceproof.NewTransitionVerifier("install-a", audience, []fenceproof.TrustedKey{key}); verifier != nil || err == nil {
			t.Fatalf("transition verifier admitted ordinary scope %+v (%v)", scope, err)
		}
	}
}

func cutoverKeys(t *testing.T, installation string, scope fenceproof.Scope) (ed25519.PrivateKey, fenceproof.TrustedKey, *fenceproof.TransitionSigner, *fenceproof.TransitionVerifier) {
	t.Helper()
	private := testKey(1)
	key := fenceproof.TrustedKey{Issuer: cutoverOwner, KeyID: cutoverKey,
		PublicKey: private.Public().(ed25519.PublicKey), Scopes: []fenceproof.Scope{scope}}
	signer, err := fenceproof.NewTransitionSigner(installation, audience, key.Issuer, key.KeyID, private, key.Scopes)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fenceproof.NewTransitionVerifier(installation, audience, []fenceproof.TrustedKey{key})
	if err != nil {
		t.Fatal(err)
	}
	return private, key, signer, verifier
}

func cutoverObservation(intent fenceproof.TransitionIntent, scope fenceproof.Scope) (time.Time, fenceproof.Attempt) {
	now := time.Date(2026, time.December, 8, 9, 10, 11, 0, time.UTC)
	return now, fenceproof.Attempt{
		Address: intent.Address, Generation: intent.SuccessorGeneration, Revision: intent.DesiredRevision,
		TargetsDigest: intent.TargetsDigest, ObservedAt: now.Add(-time.Second), RequestedAt: now.Add(-2 * time.Second),
		Kind: scope.Kind, TargetID: scope.TargetID, Mechanism: scope.Mechanism, EvidenceRef: "checkpoint-1",
	}
}

func rejectTransition(t *testing.T, verifier *fenceproof.TransitionVerifier, proof string, now time.Time,
	intent fenceproof.TransitionIntent, attempt fenceproof.Attempt) {
	t.Helper()
	if got, err := verifier.Verify(proof, now, intent, attempt); got != (fenceproof.VerifiedTransition{}) || !errors.Is(err, fenceproof.ErrEvidenceInvalid) {
		t.Fatalf("invalid transition verified = %+v (%v)", got, err)
	}
}
