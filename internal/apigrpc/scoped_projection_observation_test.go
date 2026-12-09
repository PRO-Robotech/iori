// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestScopedProjectionClaimRequiresAcceptedEffectAndOwnCredential(t *testing.T) {
	f := openScopedProjectionFixture(t)
	assert := func(path string, cert tls.Certificate, credential string, packet any, want int, trace ...string) {
		t.Helper()
		f.journal.trace = nil
		got := f.post(t, path, cert, credential, packet)
		if got.Code != want || !slices.Equal(f.journal.trace, trace) {
			t.Fatalf("%s returned %d after %v, want %d after %v", path, got.Code, f.journal.trace, want, trace)
		}
		if want != http.StatusOK && bytes.Contains(got.Body.Bytes(), []byte("reservation")) {
			t.Fatal("rejected Projection claim released a reservation")
		}
	}
	assert(ObservationProjectionClaimPath, f.projection, "guard-bearer", f.claim, http.StatusUnauthorized)
	assert(ObservationProjectionClaimPath, f.wrongKey, "projection-bearer", f.claim, http.StatusUnauthorized)
	assert(ObservationBeginPath, f.guardTLSAlias, "guard-bearer", nil, http.StatusUnauthorized)
	assert(ObservationProjectionClaimPath, f.projection, "projection-bearer", f.claim, http.StatusServiceUnavailable, "accepted-claim")

	// Late Projection has a different causal predecessor even though both
	// steps use the same private role and receipt signer.
	late := f.claim
	late.Opening, late.Step = f.lateOpening, 4
	assert(ObservationProjectionClaimPath, f.projection, "projection-bearer", late, http.StatusUnprocessableEntity)
	f.journal.accepted[1] = true
	assert(ObservationProjectionClaimPath, f.projection, "projection-bearer", f.claim, http.StatusOK,
		"accepted-claim", "authorize", "profile")
	assert(ObservationProjectionClaimPath, f.projection, "projection-bearer", f.claim, http.StatusServiceUnavailable, "accepted-claim")
}

func TestScopedProjectionDeniedClaimReleasesNoEarlyReservation(t *testing.T) {
	f := openScopedProjectionFixture(t)
	f.journal.accepted[1] = true
	f.authorizeErr = status.Error(codes.PermissionDenied, "private IAM detail")
	denied := f.post(t, ObservationProjectionClaimPath, f.projection, "projection-bearer", f.claim)
	if denied.Code != http.StatusForbidden || !slices.Equal(f.journal.trace, []string{"accepted-claim", "authorize"}) ||
		bytes.Contains(denied.Body.Bytes(), []byte("reservation")) || bytes.Contains(denied.Body.Bytes(), []byte("private IAM detail")) {
		t.Fatalf("rejected early Claim returned %d after %v", denied.Code, f.journal.trace)
	}
}

func TestScopedProjectionConfirmRequiresPostIAMAcceptance(t *testing.T) {
	for _, tc := range []struct {
		name      string
		authorize error
		profile   error
		accept    error
		want      int
		trace     []string
	}{
		{"accepted", nil, nil, nil, http.StatusOK, []string{"confirm", "authorize", "profile", "accept"}},
		{"live denial", status.Error(codes.PermissionDenied, "private detail"), nil, nil, http.StatusForbidden, []string{"confirm", "authorize"}},
		{"profile revoked", nil, access.ErrUnauthenticated, nil, http.StatusForbidden, []string{"confirm", "authorize", "profile"}},
		{"uncertain quorum write", nil, nil, walauthority.ErrObservationUnavailable, http.StatusServiceUnavailable,
			[]string{"confirm", "authorize", "profile", "accept"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := openScopedProjectionFixture(t)
			f.journal.accepted[1] = true
			first := f.post(t, ObservationProjectionClaimPath, f.projection, "projection-bearer", f.claim)
			if first.Code != http.StatusOK {
				t.Fatalf("early authorized claim failed with HTTP %d", first.Code)
			}
			var signed ObservationClaimReply
			if !decodeObservationPacket(first.Body.Bytes(), &signed) || signed.Reservation == "" {
				t.Fatal("early authorized claim produced no reservation")
			}
			f.authorizeErr, f.profileErr, f.journal.acceptErr = tc.authorize, tc.profile, tc.accept
			request := ObservationConfirmRequest{Slot: f.claim.Slot, Opening: f.claim.Opening, Step: f.claim.Step,
				Selector: f.claim.Selector, Reservation: signed.Reservation}
			f.journal.trace = nil
			done := f.post(t, ObservationProjectionConfirmPath, f.projection, "projection-bearer", request)
			if done.Code != tc.want || !slices.Equal(f.journal.trace, tc.trace) ||
				f.journal.accepted[2] != (tc.want == http.StatusOK) || bytes.Contains(done.Body.Bytes(), []byte("private detail")) {
				t.Fatalf("confirm returned %d after %v, acceptance=%v", done.Code, f.journal.trace, f.journal.accepted[2])
			}
			f.journal.trace = nil
			replay := f.post(t, ObservationProjectionConfirmPath, f.projection, "projection-bearer", request)
			if replay.Code != http.StatusServiceUnavailable || !slices.Equal(f.journal.trace, []string{"confirm"}) {
				t.Fatal("the same reservation could perform a second late check")
			}
		})
	}
}

type scopedProjectionFixture struct {
	projection, wrongKey, guardTLSAlias, ca tls.Certificate
	handler                                 *ScopedObservationHandler
	journal                                 *projectionTestJournal
	claim                                   ObservationClaimRequest
	lateOpening                             string
	profile                                 ControllerProfile
	authorizeErr, profileErr                error
}

func openScopedProjectionFixture(t *testing.T) *scopedProjectionFixture {
	t.Helper()
	uri, _ := url.Parse("spiffe://site.test/projection")
	guardURI, _ := url.Parse("spiffe://site.test/guard")
	ca := issueCertificate(t, 71, nil, 0)
	peer := issueCertificate(t, 72, &ca, x509.ExtKeyUsageClientAuth, uri)
	f := &scopedProjectionFixture{
		ca: ca, projection: peer, wrongKey: issueCertificate(t, 73, &ca, x509.ExtKeyUsageClientAuth, uri),
		guardTLSAlias: issuePlanPeerWithKey(t, ca, 74, guardURI, peer.PrivateKey.(crypto.Signer)),
	}
	effect := ControllerProfile{PeerURI: "spiffe://site.test/effect", SubjectID: "service_account:controller", ClientID: "effect-client", AccountID: "account-a"}
	guard, projection := effect, effect
	guard.PeerURI, guard.ClientID = guardURI.String(), "guard-client"
	projection.PeerURI, projection.ClientID = uri.String(), "projection-client"
	f.profile = projection
	receiptURI := "spiffe://site.test/projection-receipt"
	projectionReceipt := testProjectionVerifier(t, projectionReceiptOwner(receiptURI), "projection-key", 19)
	podReceipt := testProjectionVerifier(t, workloadobservation.ReceiptOwner{Role: workloadobservation.ReceiptGuardRole,
		Identity: "spiffe://site.test/guard-receipt"}, "pod-key", 22)
	slot, effectRequest, obs := scopedObservationFixtureWithSteps(t, effect,
		workloadobservation.ObservationStep{Verifier: projectionReceipt, Predecessors: []uint16{1}},
		workloadobservation.ObservationStep{Verifier: podReceipt, Predecessors: []uint16{2}},
		workloadobservation.ObservationStep{Verifier: projectionReceipt, Predecessors: []uint16{3}},
	)
	f.journal = &projectionTestJournal{scopedJournalFixture: slot.Journal.(*scopedJournalFixture), accepted: make(map[uint16]bool),
		claims: make(map[uint16]walauthority.ObservationClaim), confirmed: make(map[uint16]bool)}
	slot.Journal = f.journal
	slot.Guard = &ScopedGuardSlot{Profile: guard, PodStep: 3,
		Begin: func(context.Context, string) (workloadobservation.GuardOpenings, error) {
			return workloadobservation.GuardOpenings{}, ErrObservationGuardDenied
		},
		Seal: func(context.Context, string, []workloadobservation.ObservationOutcome) (bool, error) {
			return false, nil
		},
	}
	slot.Projection = &ScopedProjectionSlot{Profile: projection, OwnerURI: receiptURI, PeerKeySHA256: sha256.Sum256(peer.Leaf.RawSubjectPublicKeyInfo),
		Early: 2, EarlyEffect: 1, Late: 4, LatePod: 3}
	opening, err := slot.Openings.Verify(time.Now(), effectRequest.Opening, slot.Owner, 1, effectRequest.Selector)
	if err != nil {
		t.Fatal(err)
	}
	reserved, _, err := slot.Signer.ClaimAndSign(t.Context(), f.journal, time.Now(), opening, nil)
	if err != nil {
		t.Fatal(err)
	}
	effectSigner, err := workloadobservation.NewOwnerReceiptSigner(slot.Owner, "receipt-key", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{10}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	m := time.Now().UTC()
	receipt, err := effectSigner.Sign(m, workloadobservation.OwnerReceipt{Slot: reserved.Slot, MeasuredAt: m, ResultDigest: scopedTestDigest})
	if err != nil {
		t.Fatal(err)
	}
	early, err := slot.Signer.Sign(time.Now(), obs, 2)
	if err != nil {
		t.Fatal(err)
	}
	f.lateOpening, err = slot.Signer.Sign(time.Now(), obs, 4)
	if err != nil {
		t.Fatal(err)
	}
	f.claim = ObservationClaimRequest{Slot: slot.ID, Opening: early, Step: 2, Selector: scopedTestDigest,
		Predecessors: []workloadobservation.ObservationOutcome{{Claim: reserved.Claim, MeasuredAt: m, ResultDigest: scopedTestDigest, Receipt: receipt}}}
	f.handler, err = NewScopedObservationHandler(f, func(context.Context, workloadobservation.ObservationTarget) error {
		f.journal.trace = append(f.journal.trace, "authorize")
		return f.authorizeErr
	}, []ScopedObservationSlot{slot})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func testProjectionVerifier(t *testing.T, owner workloadobservation.ReceiptOwner, kid string, fill byte) *workloadobservation.OwnerReceiptVerifier {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{fill}, ed25519.SeedSize))
	verifier, err := workloadobservation.NewOwnerReceiptVerifier(owner, kid, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func (f *scopedProjectionFixture) VerifyController(_ context.Context, cert *x509.Certificate, bearer string) (access.Actor, error) {
	if !cert.Equal(f.projection.Leaf) || bearer != "projection-bearer" {
		return access.Actor{}, access.ErrUnauthenticated
	}
	return access.Actor{SubjectID: f.profile.SubjectID, ClientID: f.profile.ClientID,
		AccountID: f.profile.AccountID, ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func (f *scopedProjectionFixture) verifyScopedObservationProfile(_ context.Context, leaf *x509.Certificate, profile ControllerProfile) error {
	f.journal.trace = append(f.journal.trace, "profile")
	if profile != f.profile || !leaf.Equal(f.projection.Leaf) {
		return access.ErrUnauthenticated
	}
	return f.profileErr
}

func (f *scopedProjectionFixture) post(t *testing.T, path string, cert tls.Certificate, bearer string, packet any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	request.ProtoMajor = 2
	request.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{cert.Leaf},
		VerifiedChains: [][]*x509.Certificate{{cert.Leaf, f.ca.Leaf}}}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+bearer)
	reply := httptest.NewRecorder()
	f.handler.ServeHTTP(reply, request)
	return reply
}

type projectionTestJournal struct {
	*scopedJournalFixture
	claims              map[uint16]walauthority.ObservationClaim
	confirmed, accepted map[uint16]bool
	trace               []string
	acceptErr           error
}

func (j *projectionTestJournal) Claim(_ context.Context, window walauthority.ObservationWindow, step uint16, binding [32]byte,
	predecessors []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	if j.claims[step].Step != 0 || window.ID != j.window.ID {
		return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
	}
	for _, predecessor := range predecessors {
		if j.claims[predecessor.Step] != predecessor {
			return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
		}
	}
	claim := walauthority.ObservationClaim{Step: step, Binding: binding, Nonce: uuid.New(), ClaimedAt: time.Now().UTC()}
	j.claims[step] = claim
	return claim, nil
}

func (j *projectionTestJournal) ClaimAfterAcceptance(ctx context.Context, window walauthority.ObservationWindow, step uint16, binding [32]byte,
	predecessors []walauthority.ObservationClaim,
) (walauthority.ObservationClaim, error) {
	j.trace = append(j.trace, "accepted-claim")
	for _, predecessor := range predecessors {
		if !j.accepted[predecessor.Step] {
			return walauthority.ObservationClaim{}, walauthority.ErrObservationConflict
		}
	}
	return j.Claim(ctx, window, step, binding, predecessors)
}

func (j *projectionTestJournal) Confirm(_ context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
	j.trace = append(j.trace, "confirm")
	if j.confirmed[claim.Step] || window.ID != j.window.ID || j.claims[claim.Step] != claim {
		return walauthority.ErrObservationConflict
	}
	j.confirmed[claim.Step] = true
	return nil
}

func (j *projectionTestJournal) AcceptConfirmation(_ context.Context, window walauthority.ObservationWindow, claim walauthority.ObservationClaim) error {
	j.trace = append(j.trace, "accept")
	if j.acceptErr != nil {
		return j.acceptErr
	}
	if !j.confirmed[claim.Step] || j.accepted[claim.Step] || window.ID != j.window.ID || j.claims[claim.Step] != claim {
		return walauthority.ErrObservationConflict
	}
	j.accepted[claim.Step] = true
	return nil
}
