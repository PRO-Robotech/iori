// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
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
	reader := &EtcdAdmissionReader{key: testAdmissionKey, installationID: testInstallation, clusterID: testEtcdClusterID}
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
			put := request.Success[0].GetRequestPut()
			if put.Lease <= 0 {
				return false, errors.New("record without lease")
			}
			q.values[string(put.Key)] = bytes.Clone(put.Value)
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
	epoch := mustObservationEpoch(t, j)
	q.loseReply = true
	if window, err := j.Begin(t.Context(), opening, epoch); !errors.Is(err, ErrObservationUnavailable) ||
		window != (ObservationWindow{}) || len(q.revoked) != 0 {
		t.Fatalf("unknown opening exposed a window or revoked a lease: %v, %v, %v", window, err, q.revoked)
	}
	if _, err := j.Begin(t.Context(), opening, epoch); !errors.Is(err, ErrObservationConflict) ||
		len(q.revoked) != 1 || q.revoked[0] == 1 {
		t.Fatalf("later conflict released an uncertain opening: %v, %v", err, q.revoked)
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
