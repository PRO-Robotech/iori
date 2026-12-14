// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
)

func testOpening() ObservationOpening {
	return ObservationOpening{
		Partition:   sha256.Sum256([]byte("account/project/controller")),
		ScopeDigest: sha256.Sum256([]byte("installed guard graph")),
		Steps:       2,
		Deadline:    time.Now().Add(3 * time.Second).UTC().Truncate(time.Millisecond),
	}
}

func testAlternateOpening(opening ObservationOpening, slot uint8) ObservationOpening {
	opening.ScopeDigest = sha256.Sum256(append(opening.ScopeDigest[:], slot))
	opening.Slot = slot
	return opening
}

type observationQuorum struct {
	mu        sync.Mutex
	admission Admission
	values    map[string][]byte
	nextLease int64
	loseReply bool
	revoked   []int64
}

func newObservationQuorum() *observationQuorum {
	return &observationQuorum{admission: testAdmission(), values: make(map[string][]byte)}
}

func (q *observationQuorum) journal() *EtcdObservationJournal {
	const prefix = "/iori-test/observation"
	reader := &EtcdAdmissionReader{&etcdExactReader{key: testAdmissionKey, installationID: testInstallation, clusterID: testEtcdClusterID}}
	return &EtcdObservationJournal{
		reader: reader, prefix: prefix, authority: observationAuthority(reader, prefix),
		slots: 2, now: time.Now,
		admission: func(context.Context) (Admission, error) {
			q.mu.Lock()
			defer q.mu.Unlock()
			return q.admission, nil
		},
		grant: func(context.Context) (int64, error) {
			q.mu.Lock()
			defer q.mu.Unlock()
			q.nextLease++
			return q.nextLease, nil
		},
		revoke: func(_ context.Context, lease int64) {
			q.mu.Lock()
			defer q.mu.Unlock()
			q.revoked = append(q.revoked, lease)
		},
		txn: func(_ context.Context, request *etcdserverpb.TxnRequest, _ uint64) (bool, error) {
			q.mu.Lock()
			defer q.mu.Unlock()
			for _, c := range request.Compare {
				key := string(c.Key)
				value, present := q.values[key]
				switch c.Target {
				case etcdserverpb.Compare_VALUE:
					if !present || !bytes.Equal(value, c.GetValue()) {
						return false, nil
					}
				case etcdserverpb.Compare_VERSION:
					if present || c.GetVersion() != 0 {
						return false, nil
					}
				case etcdserverpb.Compare_MOD:
					if key != testAdmissionKey || uint64(c.GetModRevision()) != q.admission.Revision {
						return false, nil
					}
				default:
					return false, errors.New("unexpected comparison")
				}
			}
			if len(request.Success) == 0 || len(request.Success) > 2 {
				return false, errors.New("unexpected observation writers")
			}
			put := request.Success[0].GetRequestPut()
			if put.GetLease() <= 0 {
				return false, errors.New("record without lease")
			}
			var released string
			if len(request.Success) == 2 {
				remove := request.Success[1].GetRequestDeleteRange()
				if remove == nil || len(remove.RangeEnd) != 0 || remove.PrevKv ||
					!bytes.Equal(remove.Key, request.Compare[0].Key) || q.values[string(remove.Key)] == nil {
					return false, errors.New("release does not delete exactly the compared slot")
				}
				released = string(remove.Key)
			}
			q.values[string(put.Key)] = bytes.Clone(put.Value)
			if released != "" {
				delete(q.values, released)
			}
			if q.loseReply {
				q.loseReply = false
				return false, context.DeadlineExceeded
			}
			return true, nil
		},
	}
}

func mustObservationEpoch(t *testing.T, j *EtcdObservationJournal) ObservationEpoch {
	t.Helper()
	epoch, err := j.ReadEpoch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return epoch
}

func TestEtcdObservationClaimsAndSealOnce(t *testing.T) {
	q := newObservationQuorum()
	first, second := q.journal(), q.journal()
	opening := testOpening()
	epoch := mustObservationEpoch(t, first)
	window, err := first.Begin(t.Context(), opening, epoch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Begin(t.Context(), opening, epoch); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("second window in the same slot: %v", err)
	}
	if len(q.revoked) != 1 || q.revoked[0] == window.LeaseID {
		t.Fatalf("definite conflict must release only its own lease: %v", q.revoked)
	}
	input := sha256.Sum256([]byte("typed step input"))
	var wg sync.WaitGroup
	winners := make(chan ObservationClaim, 2)
	for _, journal := range []*EtcdObservationJournal{first, second} {
		wg.Go(func() {
			claim, err := journal.Claim(t.Context(), window, 1, input, nil)
			if err == nil {
				winners <- claim
			} else if !errors.Is(err, ErrObservationConflict) {
				t.Errorf("concurrent claim: %v", err)
			}
		})
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatalf("got %d winners for one claim", len(winners))
	}
	one := <-winners
	wrong := one
	wrong.Binding = sha256.Sum256([]byte("different binding"))
	if _, err := second.Claim(t.Context(), window, 2, input, []ObservationClaim{wrong}); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("substituted predecessor: %v", err)
	}
	two, err := second.Claim(t.Context(), window, 2, input, []ObservationClaim{one})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.SealOnce(t.Context(), window, []ObservationClaim{one}, input); !errors.Is(err, ErrObservationInvalid) {
		t.Fatalf("incomplete seal: %v", err)
	}
	claims := []ObservationClaim{one, two}
	if err := second.SealOnce(t.Context(), window, claims, input); err != nil {
		t.Fatal(err)
	}
	if err := first.SealOnce(t.Context(), window, claims, input); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("second seal: %v", err)
	}
	if q.values[first.windowKey(window)] != nil ||
		!bytes.Equal(q.values[first.claimKey(window, 1)], claimValue(one)) ||
		!bytes.Equal(q.values[first.claimKey(window, 2)], claimValue(two)) || q.values[first.sealKey(window)] == nil {
		t.Fatal("seal did not release the slot and preserve the window history")
	}
	reopened, err := second.Begin(t.Context(), opening, epoch)
	if err != nil || reopened.ID == window.ID || reopened.LeaseID == window.LeaseID {
		t.Fatalf("sealed slot did not reopen with a fresh identity: %v", err)
	}
	if err := first.SealOnce(t.Context(), window, claims, input); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("old seal won after the slot reopened: %v", err)
	}
	if _, err := first.Claim(t.Context(), window, 1, input, nil); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("old claim won after the slot reopened: %v", err)
	}
	if !bytes.Equal(q.values[first.windowKey(reopened)], openingValue(reopened)) {
		t.Fatal("a losing operation changed the replacement slot")
	}
}

func TestEtcdObservationClaimRequiresEveryExactAcceptance(t *testing.T) {
	q := newObservationQuorum()
	journal := q.journal()
	opening := testOpening()
	opening.Steps = 3
	window, err := journal.Begin(t.Context(), opening, mustObservationEpoch(t, journal))
	if err != nil {
		t.Fatal(err)
	}
	input := sha256.Sum256([]byte("typed step input"))
	first, err := journal.Claim(t.Context(), window, 1, input, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := journal.Claim(t.Context(), window, 2, input, []ObservationClaim{first})
	if err != nil {
		t.Fatalf("ordinary Claim changed without post-IAM acceptance: %v", err)
	}
	if _, err := journal.ClaimAfterAcceptance(t.Context(), window, 3, input, nil); !errors.Is(err, ErrObservationInvalid) {
		t.Fatalf("acceptance-aware Claim allowed an empty predecessor list: %v", err)
	}
	for _, claim := range []ObservationClaim{first, second} {
		if err := journal.Confirm(t.Context(), window, claim); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.AcceptConfirmation(t.Context(), window, first); err != nil {
		t.Fatal(err)
	}
	prior := []ObservationClaim{first, second}
	if _, err := journal.ClaimAfterAcceptance(t.Context(), window, 3, input, prior); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("one accepted and one merely confirmed predecessor authorized Plan: %v", err)
	}

	// A marker key with the wrong exact acceptance cannot substitute for the
	// persisted claim. Otherwise a presence-only comparison would succeed.
	wrong := second
	wrong.ClaimedAt = second.ClaimedAt.Add(time.Nanosecond)
	key := journal.acceptanceKey(window, second.Step)
	q.values[key] = claimValue(wrong)
	if _, err := journal.ClaimAfterAcceptance(t.Context(), window, 3, input, prior); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("wrong acceptance value authorized Plan: %v", err)
	}
	if _, exists := q.values[journal.claimKey(window, 3)]; exists {
		t.Fatal("an unaccepted transaction wrote the Plan claim")
	}
	delete(q.values, key)
	if err := journal.AcceptConfirmation(t.Context(), window, second); err != nil {
		t.Fatal(err)
	}
	if _, err := journal.ClaimAfterAcceptance(t.Context(), window, 3, input, prior); err != nil {
		t.Fatal(err)
	}
	if _, err := q.journal().ClaimAfterAcceptance(t.Context(), window, 3, input, prior); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("another replica reserved the same Plan claim: %v", err)
	}
}

func TestEtcdObservationResultMustMatchAcceptanceForClaimAndSeal(t *testing.T) {
	q := newObservationQuorum()
	first, second := q.journal(), q.journal()
	ctx := t.Context()
	window, err := first.Begin(ctx, testOpening(), mustObservationEpoch(t, first))
	if err != nil {
		t.Fatal(err)
	}
	input := sha256.Sum256([]byte("typed step input"))
	acceptedResult := sha256.Sum256([]byte("accepted owner receipt"))
	otherResult := sha256.Sum256([]byte("other receipt for the same claim"))
	seal := sha256.Sum256([]byte("complete signed result"))
	predecessor, err := first.Claim(ctx, window, 1, input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Confirm(ctx, window, predecessor); err != nil {
		t.Fatal(err)
	}
	if _, err := second.ClaimAfterAcceptedObservationResult(ctx, window, 2, input, predecessor, acceptedResult); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("unaccepted result authorized a dependent step: %v", err)
	}
	if err := first.AcceptObservationResult(ctx, window, predecessor, acceptedResult); err != nil {
		t.Fatal(err)
	}
	if err := second.AcceptObservationResult(ctx, window, predecessor, otherResult); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("the same reservation accepted another result: %v", err)
	}
	if _, err := second.ClaimAfterAcceptance(ctx, window, 2, input, []ObservationClaim{predecessor}); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("claim-only acceptance was interchangeable with result acceptance: %v", err)
	}
	if _, err := second.ClaimAfterAcceptedObservationResult(ctx, window, 2, input, predecessor, otherResult); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("a different result authorized a dependent step: %v", err)
	}
	dependent, err := second.ClaimAfterAcceptedObservationResult(ctx, window, 2, input, predecessor, acceptedResult)
	if err != nil {
		t.Fatal(err)
	}
	claims := []ObservationClaim{predecessor, dependent}
	if err := second.SealConfirmedWithObservationResultOnce(ctx, window, claims, seal, []uint16{1}, 1, otherResult); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("another accepted result sealed the observed window: %v", err)
	}
	if err := second.SealConfirmedWithObservationResultOnce(ctx, window, claims, seal, nil, 1, acceptedResult); !errors.Is(err, ErrObservationInvalid) {
		t.Fatalf("seal omitted the result acceptance step: %v", err)
	}
	if err := second.SealConfirmedWithObservationResultOnce(ctx, window, claims, seal, []uint16{1}, 1, acceptedResult); err != nil {
		t.Fatal(err)
	}
	if _, exists := q.values[second.windowKey(window)]; exists {
		t.Fatal("the verified seal did not release its slot")
	}
}

func TestEtcdObservationBeginAnyUsesOneLeaseAndTriesSlotsInOrder(t *testing.T) {
	q := newObservationQuorum()
	first, second := q.journal(), q.journal()
	opening := testOpening()
	alternate := testAlternateOpening(opening, 1)
	epoch := mustObservationEpoch(t, first)
	incumbent, err := first.Begin(t.Context(), opening, epoch)
	if err != nil {
		t.Fatal(err)
	}
	var attempts []*etcdserverpb.PutRequest
	transact := second.txn
	second.txn = func(ctx context.Context, request *etcdserverpb.TxnRequest, revision uint64) (bool, error) {
		attempts = append(attempts, request.Success[0].GetRequestPut())
		return transact(ctx, request, revision)
	}

	openings := []ObservationOpening{opening, alternate}
	selected, err := second.BeginAny(t.Context(), openings, epoch)
	if err != nil || selected.ObservationOpening != alternate || selected.AdmissionRevision != incumbent.AdmissionRevision ||
		len(attempts) != 2 || q.nextLease != 2 || len(q.revoked) != 0 {
		t.Fatalf("did not select the first free slot with one lease: slot %d, attempts %d, error %v", selected.Slot, len(attempts), err)
	}
	firstAttempt := selected
	firstAttempt.ObservationOpening = opening
	for index, window := range []ObservationWindow{firstAttempt, selected} {
		put := attempts[index]
		if put.Lease != selected.LeaseID || string(put.Key) != second.windowKey(window) || !bytes.Equal(put.Value, openingValue(window)) {
			t.Fatalf("attempt %d changed the opening UUID, lease, or prepared binding", index)
		}
	}
	if window, err := first.BeginAny(t.Context(), openings, epoch); !errors.Is(err, ErrObservationConflict) ||
		window != (ObservationWindow{}) || !slices.Equal(q.revoked, []int64{3}) {
		t.Fatalf("exhausted slots did not release exactly the rejected lease: %v, %v", err, q.revoked)
	}
}

func TestEtcdObservationBeginAnyValidatesEveryCandidateBeforeWriting(t *testing.T) {
	q := newObservationQuorum()
	journal := q.journal()
	opening := testOpening()
	alternate := testAlternateOpening(opening, 1)
	epoch := mustObservationEpoch(t, journal)
	for _, test := range []struct {
		name   string
		change func(*ObservationOpening)
	}{
		{"partition", func(o *ObservationOpening) { o.Partition = sha256.Sum256([]byte("other tenant quota")) }},
		{"deadline", func(o *ObservationOpening) { o.Deadline = o.Deadline.Add(-time.Millisecond) }},
		{"step count", func(o *ObservationOpening) { o.Steps++ }},
		{"duplicate slot", func(o *ObservationOpening) { o.Slot = opening.Slot }},
		{"foreign slot", func(o *ObservationOpening) { o.Slot = journal.slots }},
		{"missing hash", func(o *ObservationOpening) { o.ScopeDigest = [sha256.Size]byte{} }},
		{"duplicate digest", func(o *ObservationOpening) { o.ScopeDigest = opening.ScopeDigest }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := alternate
			test.change(&bad)
			if window, err := journal.BeginAny(t.Context(), []ObservationOpening{opening, bad}, epoch); !errors.Is(err, ErrObservationInvalid) ||
				window != (ObservationWindow{}) || q.nextLease != 0 || len(q.values) != 0 {
				t.Fatalf("invalid alternate reserved a lease or wrote a slot: %v", err)
			}
		})
	}
	for _, openings := range [][]ObservationOpening{nil, {opening, alternate, opening}} {
		if _, err := journal.BeginAny(t.Context(), openings, epoch); !errors.Is(err, ErrObservationInvalid) || q.nextLease != 0 {
			t.Fatalf("unbounded slot list reserved a lease: %v", err)
		}
	}
}

func TestEtcdObservationClosesOnUnknownWriteAndChangedAdmission(t *testing.T) {
	q := newObservationQuorum()
	first, second := q.journal(), q.journal()
	opening := testOpening()
	window, err := first.Begin(t.Context(), opening, mustObservationEpoch(t, first))
	if err != nil {
		t.Fatal(err)
	}
	input := sha256.Sum256([]byte("typed step input"))
	q.loseReply = true
	claim, err := first.Claim(t.Context(), window, 1, input, nil)
	if !errors.Is(err, ErrObservationUnavailable) || claim != (ObservationClaim{}) {
		t.Fatalf("unknown write returned %v, %v", claim, err)
	}
	if _, err := second.Claim(t.Context(), window, 1, input, nil); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("lost confirmation could replay the claim: %v", err)
	}
	q.admission.Revision++
	q.admission.Generation++
	if _, err := second.Claim(t.Context(), window, 2, input, nil); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("old WAL admission could advance the observation: %v", err)
	}
	second.now = func() time.Time { return window.Deadline }
	if _, err := second.Claim(t.Context(), window, 2, input, nil); !errors.Is(err, ErrObservationInvalid) {
		t.Fatalf("expired observation: %v", err)
	}
}

func TestEtcdObservationOpeningIsScopedToAuthority(t *testing.T) {
	q := newObservationQuorum()
	first, second := q.journal(), q.journal()
	window, err := first.Begin(t.Context(), testOpening(), mustObservationEpoch(t, first))
	if err != nil {
		t.Fatal(err)
	}
	second.reader.clusterID++
	second.authority = observationAuthority(second.reader, second.prefix)
	input := sha256.Sum256([]byte("valid step binding"))
	if claim, err := second.Claim(t.Context(), window, 1, input, nil); !errors.Is(err, ErrObservationInvalid) ||
		claim != (ObservationClaim{}) {
		t.Fatalf("foreign authority accepted opening: %v, %v", claim, err)
	}
}

func TestEtcdObservationRetainsLeaseOnUnknownOpening(t *testing.T) {
	q := newObservationQuorum()
	j := q.journal()
	opening := testOpening()
	alternate := testAlternateOpening(opening, 1)
	epoch := mustObservationEpoch(t, j)
	q.loseReply = true
	if window, err := j.BeginAny(t.Context(), []ObservationOpening{opening, alternate}, epoch); !errors.Is(err, ErrObservationUnavailable) ||
		window != (ObservationWindow{}) || len(q.revoked) != 0 || len(q.values) != 1 ||
		q.values[j.windowKey(ObservationWindow{ObservationOpening: alternate})] != nil {
		t.Fatalf("unknown opening exposed a window or revoked a lease: %v, %v, %v", window, err, q.revoked)
	}
	if _, err := j.Begin(t.Context(), opening, epoch); !errors.Is(err, ErrObservationConflict) ||
		len(q.revoked) != 1 || q.revoked[0] == 1 {
		t.Fatalf("later conflict released an uncertain opening: %v, %v", err, q.revoked)
	}
}

func TestEtcdObservationBeginAnyStopsAfterAdmissionChangesBetweenCandidates(t *testing.T) {
	q := newObservationQuorum()
	first, second := q.journal(), q.journal()
	opening := testOpening()
	alternate := testAlternateOpening(opening, 1)
	epoch := mustObservationEpoch(t, first)
	if _, err := first.Begin(t.Context(), opening, epoch); err != nil {
		t.Fatal(err)
	}
	transact := second.txn
	attempts := 0
	second.txn = func(ctx context.Context, request *etcdserverpb.TxnRequest, revision uint64) (bool, error) {
		applied, err := transact(ctx, request, revision)
		attempts++
		q.admission.Revision++
		return applied, err
	}
	if window, err := second.BeginAny(t.Context(), []ObservationOpening{opening, alternate}, epoch); !errors.Is(err, ErrObservationConflict) ||
		window != (ObservationWindow{}) || attempts != 1 || !slices.Equal(q.revoked, []int64{2}) || len(q.values) != 1 {
		t.Fatalf("changed WAL epoch permitted a later slot attempt: %d attempts, %v", attempts, err)
	}
	if newWindow, err := first.Begin(t.Context(), alternate, mustObservationEpoch(t, first)); err != nil ||
		newWindow.AdmissionRevision == epoch.revision {
		t.Fatalf("alternate could not open from a freshly admitted target: %v", err)
	}
}

func TestEtcdObservationLostSealReplyDoesNotAuthorizeTheOldWindow(t *testing.T) {
	q := newObservationQuorum()
	first, second := q.journal(), q.journal()
	opening := testOpening()
	opening.Steps = 1
	epoch := mustObservationEpoch(t, first)
	window, err := first.Begin(t.Context(), opening, epoch)
	if err != nil {
		t.Fatal(err)
	}
	input := sha256.Sum256([]byte("verified step"))
	claim, err := first.Claim(t.Context(), window, 1, input, nil)
	if err != nil {
		t.Fatal(err)
	}
	claims := []ObservationClaim{claim}
	q.loseReply = true
	if err := first.SealOnce(t.Context(), window, claims, input); !errors.Is(err, ErrObservationUnavailable) ||
		q.values[first.windowKey(window)] != nil || q.values[first.sealKey(window)] == nil || len(q.revoked) != 0 {
		t.Fatalf("lost seal acknowledgement did not leave the committed pair unconfirmed: %v", err)
	}
	reopened, err := second.Begin(t.Context(), opening, epoch)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.SealOnce(t.Context(), window, claims, input); !errors.Is(err, ErrObservationConflict) ||
		!bytes.Equal(q.values[second.windowKey(reopened)], openingValue(reopened)) {
		t.Fatalf("retry of an uncertain seal affected the replacement slot: %v", err)
	}
}

func TestEtcdObservationLostConfirmationCannotBeUsedTwice(t *testing.T) {
	q := newObservationQuorum()
	first, second := q.journal(), q.journal()
	epoch := mustObservationEpoch(t, first)
	window, err := first.Begin(t.Context(), testOpening(), epoch)
	if err != nil {
		t.Fatal(err)
	}
	binding := sha256.Sum256([]byte("late read"))
	claim, err := first.Claim(t.Context(), window, 1, binding, nil)
	if err != nil {
		t.Fatal(err)
	}
	q.loseReply = true
	if err := first.Confirm(t.Context(), window, claim); !errors.Is(err, ErrObservationUnavailable) {
		t.Fatalf("unconfirmed late check was exposed as successful: %v", err)
	}
	if err := second.Confirm(t.Context(), window, claim); !errors.Is(err, ErrObservationConflict) {
		t.Fatalf("a second late check accepted the consumed claim: %v", err)
	}
}

func TestEtcdObservationChecksExactSealDeleteResponse(t *testing.T) {
	put := &etcdserverpb.ResponseOp{Response: &etcdserverpb.ResponseOp_ResponsePut{ResponsePut: &etcdserverpb.PutResponse{}}}
	deletion := func(count int64) *etcdserverpb.ResponseOp {
		return &etcdserverpb.ResponseOp{Response: &etcdserverpb.ResponseOp_ResponseDeleteRange{
			ResponseDeleteRange: &etcdserverpb.DeleteRangeResponse{Deleted: count},
		}}
	}
	if !validObservationWrites([]*etcdserverpb.ResponseOp{put}, 1) ||
		!validObservationWrites([]*etcdserverpb.ResponseOp{put, deletion(1)}, 2) {
		t.Fatal("valid transaction response was rejected")
	}
	for _, response := range [][]*etcdserverpb.ResponseOp{
		{put}, {put, nil}, {put, put}, {deletion(1), put}, {put, deletion(0)}, {put, deletion(2)},
		{put, deletion(1), deletion(1)},
	} {
		if validObservationWrites(response, 2) {
			t.Fatal("accepted a seal response without exactly one slot deletion")
		}
	}
}

func TestEtcdObservationDoesNotRebindFirstTargetAdmission(t *testing.T) {
	q := newObservationQuorum()
	j := q.journal()
	beforeTarget := mustObservationEpoch(t, j)
	q.admission.Revision++
	q.admission.Generation++
	if window, err := j.Begin(t.Context(), testOpening(), beforeTarget); !errors.Is(err, ErrObservationConflict) ||
		window != (ObservationWindow{}) {
		t.Fatalf("opening silently accepted a newer WAL epoch: %v, %v", window, err)
	}
	if _, err := j.Begin(t.Context(), testOpening(), mustObservationEpoch(t, j)); err != nil {
		t.Fatalf("a fresh epoch cannot open a distinct observation: %v", err)
	}
}
