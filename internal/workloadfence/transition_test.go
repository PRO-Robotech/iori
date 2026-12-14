// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
)

func TestWorkloadTransitionAttestationRequiresInstalledNativeCheckpoint(t *testing.T) {
	f := newRoutedWorkloadFixture(t)
	key := f.owner.key
	pair, controller := f.request.Pair, f.request.ControllerIdentity
	pair.Generation++
	intent := fenceproof.TransitionIntent{
		InstallationID: key.InstallationID, Address: fenceproof.Address(key.Address),
		PreviousPolicy: fenceproof.TransitionPolicy{Generation: 2},
		NextPolicy: fenceproof.TransitionPolicy{ID: "builder", Revision: "v1", Generation: 3,
			Digest: "sha256:" + strings.Repeat("a", 64)},
		PreviousAssignmentGeneration: pair.Generation - 1, SuccessorGeneration: pair.Generation,
		DesiredRevision: pair.Revision, TargetsDigest: pair.TargetsDigest, ControllerSubjectID: controller,
		AssignmentOperationID: "ior-00000000000000001",
	}
	authority := &installedProofAuthority{testFenceAuthority: f.authority, intent: &intent}
	scope := fenceproof.Scope{Kind: "workloads", TargetID: key.TargetID, Mechanism: installedMechanism}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const issuer, keyID = "transition-owner", "transition-key"
	transition, err := fenceproof.NewTransitionSigner(key.InstallationID, "test-audience", issuer, keyID, private, []fenceproof.Scope{scope})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fenceproof.NewTransitionVerifier(key.InstallationID, "test-audience", []fenceproof.TrustedKey{{
		Issuer: issuer, KeyID: keyID, PublicKey: public, Scopes: []fenceproof.Scope{scope},
	}})
	if err != nil {
		t.Fatal(err)
	}
	proofs := f.owner.proofs
	proofs.TransitionSigner = transition
	missingAuthority, err := NewOwner(key, f.owner.object, f.journal, f.backend, f.authority, proofs)
	if missingAuthority != nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("transition signer without an assignment authority = %v", err)
	}
	f.owner.authority, f.owner.proofs = authority, proofs
	f.prepare(t, pair, controller)
	var at time.Time
	attest := func() (fenceproof.Proof, error) {
		return f.owner.AttestInstalled(t.Context(), pair, controller, at)
	}
	assertDenied := func() {
		t.Helper()
		if result, err := attest(); err == nil || result != (fenceproof.Proof{}) {
			t.Fatalf("unexpected proof from unverified checkpoint: %+v, %v", result, err)
		}
	}
	assertDenied()
	f.install(t, pair, controller)
	installed := f.journal.head
	point := installed.InstalledAt.Truncate(time.Millisecond).Add(time.Millisecond)
	if wait := time.Until(point); wait > 0 {
		time.Sleep(wait)
	}
	at = point
	// Keep both journal times fixed so a change of resourceVersion alone
	// distinguishes the two attested native reads.
	journal := &attestationJournal{Journal: f.journal, readAt: time.Now().UTC()}
	f.owner.journal = journal
	current := f.backend.state
	issued, err := attest()
	if err != nil || issued.Target.Kind != scope.Kind || issued.Target.TargetID != scope.TargetID ||
		!strings.HasPrefix(issued.EvidenceRef, installedEvidenceRef(*installed)+".") {
		t.Fatalf("installed transition proof = %+v, %v", issued, err)
	}
	attempt := fenceproof.Attempt{Address: intent.Address, Generation: pair.Generation, Revision: pair.Revision,
		TargetsDigest: pair.TargetsDigest, ObservedAt: at, RequestedAt: installed.InstalledAt, Kind: scope.Kind,
		TargetID: scope.TargetID, Mechanism: scope.Mechanism, EvidenceRef: issued.EvidenceRef}
	if _, err := verifier.Verify(issued.Attestation, time.Now().UTC(), intent, attempt); err != nil {
		t.Fatalf("verify exact transition: %v", err)
	}
	if _, err := proofs.Verifier.Verify(issued.Attestation, time.Now().UTC(), attempt); err == nil {
		t.Fatal("ordinary proof verifier accepted the transition")
	}
	different := intent
	different.AssignmentOperationID = "ior-00000000000000002"
	if _, err := verifier.Verify(issued.Attestation, time.Now().UTC(), different, attempt); err == nil {
		t.Fatal("transition proof accepted another assignment operation")
	}
	f.backend.state.ResourceVersion = "77"
	newRead, err := attest()
	if err != nil || newRead.EvidenceRef == issued.EvidenceRef {
		t.Fatalf("changed physical resourceVersion was not bound: %+v %v", newRead, err)
	}
	f.backend.state = current

	for _, tc := range []struct {
		name string
		edit func()
	}{
		{"foreign UID", func() { f.backend.state.Object.UID = "replacement" }},
		{"missing native resourceVersion", func() { f.backend.state.ResourceVersion = "" }},
		{"wrong gate marker", func() { f.backend.state.Gate = bootstrapGate }},
		{"wrong command marker", func() { f.backend.state.Command = "unknown-command" }},
		{"unsettled command", func() { f.journal.head.Pending = &Command{ID: "pending"} }},
		{"unsettled seal", func() { f.journal.head.Seal = &SealIntent{} }},
		{"unconfirmed initial WAL", func() { journal.fail = true }},
		{"unconfirmed WAL readback", func() { f.backend.beforeRead = func() { journal.fail = true } }},
		{"superseded journal sequence", func() {
			f.backend.beforeRead = func() {
				next := *f.journal.head
				next.Sequence++
				f.journal.head = &next
			}
		}},
		{"authoritative target refused", func() { authority.err = ErrStale }},
		{"no transition signing key", func() { f.owner.proofs.TransitionSigner = nil }},
		{"observation predates close", func() { at = point.Add(-time.Millisecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			head := *installed
			f.journal.head = &head
			f.backend.state, f.owner.proofs = current, proofs
			journal.fail, authority.err, at = false, nil, point
			tc.edit()
			assertDenied()
		})
	}

	f.journal.head, f.backend.state, f.owner.proofs = installed, current, proofs
	journal.fail, authority.intent, authority.err, at = false, nil, nil, point
	ordinary, err := attest()
	attempt.EvidenceRef = ordinary.EvidenceRef
	if err != nil || ordinary.EvidenceRef != installedEvidenceRef(*installed) {
		t.Fatalf("ordinary proof = %+v, %v", ordinary, err)
	}
	if _, err := proofs.Verifier.Verify(ordinary.Attestation, time.Now().UTC(), attempt); err != nil {
		t.Fatalf("verify ordinary proof: %v", err)
	}
	if f.backend.state != current || f.journal.head.Sequence != installed.Sequence || f.backend.workloadAttempts != 0 {
		t.Fatal("attestation changed physical or durable state")
	}
}

type installedProofAuthority struct {
	*testFenceAuthority
	intent *fenceproof.TransitionIntent
	err    error
}

func TestWorkloadOpeningRequiresThePublishedBaseTransition(t *testing.T) {
	f := newRoutedWorkloadFixture(t)
	pair, controller := f.request.Pair, f.request.ControllerIdentity
	pair.Generation++
	f.prepare(t, pair, controller)
	f.install(t, pair, controller)
	installed, physical := *f.journal.head, f.backend.state
	const pin = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	const nextPolicyGeneration = 2
	expires := time.Now().Add(time.Minute).Truncate(time.Second)
	authority := &publishedBaseAuthority{testFenceAuthority: f.authority, admission: BaseAdmission{Key: f.owner.key,
		Pair: pair, ControllerIdentity: controller, PolicyGeneration: nextPolicyGeneration, ActivationDigest: pin}, expires: expires}
	f.owner.authority = authority
	barrier := BarrierSubmission{ObservedAt: installed.InstalledAt}
	open := func() (Snapshot, error) {
		return f.owner.BeginOpen(t.Context(), installed.Sequence, controller, barrier)
	}
	f.backend.state.ResourceVersion = ""
	if _, err := open(); err == nil || authority.calls != 0 {
		t.Fatalf("unconfirmed local state reached opening proof verification: %v", err)
	}
	f.backend.state = physical
	authority.expires = time.Now().Add(-time.Second)
	if _, err := open(); !errors.Is(err, ErrStale) || f.journal.head.Sequence != installed.Sequence {
		t.Fatalf("expired mixed barrier changed the closed gate: %v", err)
	}
	authority.expires = expires
	opening, err := open()
	if err != nil || opening.Fence == nil || opening.Fence.State != Opening || opening.Fence.BarrierDigest != pin ||
		!opening.Fence.BarrierExpiresAt.Equal(expires) || !opening.Fence.BaseAdmission.matches(*opening.Fence) ||
		!authority.checkpoint.ClosedAt.Equal(installed.InstalledAt) || authority.checkpoint.EvidenceRef != installedEvidenceRef(installed) ||
		authority.checkpoint.MeasuredAt.Before(installed.InstalledAt) || f.backend.state != physical {
		t.Fatalf("mixed barrier opening did not bind its WAL checkpoint: %+v, %v", opening, err)
	}
}

type publishedBaseAuthority struct {
	*testFenceAuthority
	admission  BaseAdmission
	expires    time.Time
	checkpoint TransitionOpeningCheckpoint
	calls      int
}

func (a *publishedBaseAuthority) AuthorizeBaseAdmission(context.Context, Key, Pair, string) (BaseAdmission, error) {
	return a.admission, nil
}

func (a *publishedBaseAuthority) VerifyTransitionOpening(_ context.Context, key Key, pair Pair, controller, activationDigest string,
	checkpoint TransitionOpeningCheckpoint, _ BarrierSubmission) (time.Time, error) {
	a.calls++
	if key != a.admission.Key || pair != a.admission.Pair || controller != a.admission.ControllerIdentity ||
		activationDigest != a.admission.ActivationDigest {
		return time.Time{}, ErrDenied
	}
	a.checkpoint = checkpoint
	return a.expires, nil
}

func (a *installedProofAuthority) AuthorizeInstalledProof(context.Context, Key, Pair, string) (*fenceproof.TransitionIntent, error) {
	return a.intent, a.err
}

type attestationJournal struct {
	Journal
	readAt time.Time
	fail   bool
}

func (j *attestationJournal) Read(ctx context.Context, key Key, id string) (Snapshot, error) {
	if j.fail {
		return Snapshot{}, ErrUnavailable
	}
	result, err := j.Journal.Read(ctx, key, id)
	result.ReadAt = j.readAt
	return result, err
}
