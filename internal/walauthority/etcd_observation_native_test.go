// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64

package walauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/testetcd"
)

const nativeObservationPrefix = "/iori/" + testInstallation + "/observation"

func TestEtcdObservationJournalNative(t *testing.T) {
	cluster := startNativeObservation(t)
	first := cluster.journal(t, []int{0, 1, 2})
	second := cluster.journal(t, []int{1, 2, 0})
	admin := etcdserverpb.NewKVClient(cluster.admin.members[0].conn)
	writer := etcdserverpb.NewKVClient(first.reader.members[0].conn)
	original := testAdmission()
	originalRevision := putNativeAdmission(t, admin, original)
	input := sha256.Sum256([]byte("exact immutable step input"))
	result := sha256.Sum256([]byte("verified ordered owner results"))

	t.Run("native RBAC and separate member channels", func(t *testing.T) {
		for index, journal := range []*EtcdObservationJournal{first, second} {
			admission, err := journal.reader.CurrentAdmission(t.Context(), testInstallation)
			if err != nil || admission.Revision != originalRevision || admission.Generation != original.Generation ||
				journal.reader.members[journal.reader.preferred.Load()].id != cluster.MemberID(index) {
				t.Fatalf("reader %d did not reach its own pinned member and exact WAL admission: %+v, %v", index, admission, err)
			}
		}

		allowed := nativeObservationPrefix + "/writer-control"
		unrelated := nativeObservationPrefix + "-other/untouched"
		exact := func(key string) *etcdserverpb.RangeRequest {
			return &etcdserverpb.RangeRequest{Key: []byte(key)}
		}
		putNativeKey(t, admin, unrelated, []byte("neighbor"))
		putNativeKey(t, writer, allowed, []byte("scoped"))
		if got := readNativeKeys(t, writer, exact(allowed)); got.Count != 1 || string(got.Kvs[0].Value) != "scoped" {
			t.Fatal("the dedicated writer cannot read its own observation prefix")
		}
		for _, key := range []string{testAdmissionKey, unrelated} {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			_, err := writer.Put(ctx, &etcdserverpb.PutRequest{Key: []byte(key), Value: []byte("forbidden")})
			cancel()
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("write escaped native RBAC at %s: %v", key, err)
			}
		}
		for _, request := range []*etcdserverpb.RangeRequest{
			exact(unrelated), {Key: []byte(testAdmissionKey), RangeEnd: []byte(testAdmissionKey + "0")},
		} {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			_, err := writer.Range(ctx, request)
			cancel()
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("writer can read outside its exact WAL key or observation prefix: %v", err)
			}
		}
		if current := readNativeKeys(t, admin, exact(testAdmissionKey)); current.Count != 1 ||
			uint64(current.Kvs[0].ModRevision) != originalRevision ||
			!bytes.Equal(current.Kvs[0].Value, testEtcdRecord(t, original)) {
			t.Fatal("rejected writer changed the persistent admission")
		}
		if neighbor := readNativeKeys(t, admin, exact(unrelated)); neighbor.Count != 1 ||
			string(neighbor.Kvs[0].Value) != "neighbor" || neighbor.Kvs[0].Version != 1 {
			t.Fatal("rejected writer changed the unrelated key")
		}
	})

	t.Run("one durable claim and seal across replicas releases a reusable slot", func(t *testing.T) {
		opening := nativeOpening(t, 2)
		window := beginNativeObservation(t, first, opening)
		if _, err := second.Begin(t.Context(), opening, readNativeEpoch(t, second)); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("another replica took the occupied native slot: %v", err)
		}
		alternate := testAlternateOpening(opening, 1)
		if selected, err := second.BeginAny(t.Context(), []ObservationOpening{opening, alternate}, readNativeEpoch(t, second)); err != nil ||
			selected.ObservationOpening != alternate {
			t.Fatalf("the occupied native slot prevented opening a valid alternate: %v", err)
		}
		one := raceNativeObservation(t, first, second, func(journal *EtcdObservationJournal) (ObservationClaim, error) {
			return journal.Claim(t.Context(), window, 1, input, nil)
		})
		wrong := one
		wrong.ClaimedAt = one.ClaimedAt.Add(time.Nanosecond)
		if err := second.Confirm(t.Context(), window, wrong); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("different claim time could reserve a late check: %v", err)
		}
		raceNativeObservation(t, first, second, func(journal *EtcdObservationJournal) (struct{}, error) {
			return struct{}{}, journal.Confirm(t.Context(), window, one)
		})
		if _, err := second.Claim(t.Context(), window, 2, input, []ObservationClaim{wrong}); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("another claim time matched the native predecessor: %v", err)
		}
		two := claimNativeObservation(t, second, window, 2, input, one)
		claims := []ObservationClaim{one, two}
		required := []uint16{1, 2}
		if err := second.AcceptConfirmation(t.Context(), window, two); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("an Effect claim without a reserved late check was accepted: %v", err)
		}
		if err := second.AcceptConfirmation(t.Context(), window, wrong); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("a different claim time accepted the late check: %v", err)
		}
		if err := second.SealConfirmedOnce(t.Context(), window, claims, result, []uint16{1}); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("a reserved but unaccepted late check released the native slot: %v", err)
		}
		raceNativeObservation(t, first, second, func(journal *EtcdObservationJournal) (struct{}, error) {
			return struct{}{}, journal.AcceptConfirmation(t.Context(), window, one)
		})
		if err := first.SealConfirmedOnce(t.Context(), window, claims, result, required); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("one successful late check stood in for another Effect step: %v", err)
		}
		if err := second.Confirm(t.Context(), window, two); err != nil {
			t.Fatal(err)
		}
		if err := first.AcceptConfirmation(t.Context(), window, two); err != nil {
			t.Fatal(err)
		}
		raceNativeObservation(t, first, second, func(journal *EtcdObservationJournal) (struct{}, error) {
			return struct{}{}, journal.SealConfirmedOnce(t.Context(), window, claims, result, required)
		})
		records := readNativeKeys(t, admin, nativeWindowRange(first, window))
		want := map[string][]byte{
			first.claimKey(window, 1):        claimValue(one),
			first.confirmationKey(window, 1): claimValue(one),
			first.acceptanceKey(window, 1):   claimValue(one),
			first.claimKey(window, 2):        claimValue(two),
			first.confirmationKey(window, 2): claimValue(two),
			first.acceptanceKey(window, 2):   claimValue(two),
			first.sealKey(window):            []byte(fmt.Sprintf("%x", result)),
		}
		if records.Count != int64(len(want)) {
			t.Fatalf("expected %d persisted native records, got %d", len(want), records.Count)
		}
		for _, record := range records.Kvs {
			if record.Lease != window.LeaseID || record.Version != 1 ||
				!bytes.Equal(record.Value, want[string(record.Key)]) {
				t.Fatalf("unexpected persisted native record at %s", record.Key)
			}
		}
		if err := first.SealOnce(t.Context(), window, claims, result); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("the sealed native window won a second CAS: %v", err)
		}
		// Reopen within the old operation deadline while its history is present.
		reopened := beginNativeObservation(t, second, opening)
		if reopened.ID == window.ID || reopened.LeaseID == window.LeaseID {
			t.Fatal("the freed native slot reused the old window identity")
		}
		if err := first.SealOnce(t.Context(), window, claims, result); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("the old seal could delete the replacement slot: %v", err)
		}
		if _, err := first.Claim(t.Context(), window, 1, input, nil); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("the old claim could use the replacement slot: %v", err)
		}
		if err := first.Confirm(t.Context(), window, one); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("the old late check could use the replacement slot: %v", err)
		}
		if err := first.AcceptConfirmation(t.Context(), window, one); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("the old acceptance could use the replacement slot: %v", err)
		}
		if got := readNativeKeys(t, admin, &etcdserverpb.RangeRequest{Key: []byte(second.windowKey(reopened))}); got.Count != 1 ||
			got.Kvs[0].Lease != reopened.LeaseID || !bytes.Equal(got.Kvs[0].Value, openingValue(reopened)) {
			t.Fatal("a losing transaction changed the replacement slot")
		}
		claimNativeObservation(t, second, reopened, 1, input)
		waitNativeWindowGone(t, admin, first, window)
		if err := first.SealOnce(t.Context(), window, claims, result); !errors.Is(err, ErrObservationInvalid) {
			t.Fatalf("expired native seal replay: %v", err)
		}
	})

	t.Run("Plan reserves only after accepting its exact Effect predecessor", func(t *testing.T) {
		window := beginNativeObservation(t, first, nativeOpening(t, 2))
		effect := claimNativeObservation(t, first, window, 1, input)
		if err := second.Confirm(t.Context(), window, effect); err != nil {
			t.Fatal(err)
		}
		prior := []ObservationClaim{effect}
		if _, err := second.ClaimAfterAcceptance(t.Context(), window, 2, input, prior); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("the reserved but unaccepted Effect check authorized Plan: %v", err)
		}
		key := &etcdserverpb.RangeRequest{Key: []byte(second.claimKey(window, 2))}
		if got := readNativeKeys(t, admin, key); got.Count != 0 {
			t.Fatal("a rejected native transaction left a Plan claim")
		}
		if err := first.AcceptConfirmation(t.Context(), window, effect); err != nil {
			t.Fatal(err)
		}
		wrong := effect
		wrong.ClaimedAt = effect.ClaimedAt.Add(time.Nanosecond)
		if _, err := second.ClaimAfterAcceptance(t.Context(), window, 2, input, []ObservationClaim{wrong}); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("an acceptance for a different claim authorized Plan: %v", err)
		}
		plan := raceNativeObservation(t, first, second, func(journal *EtcdObservationJournal) (ObservationClaim, error) {
			return journal.ClaimAfterAcceptance(t.Context(), window, 2, input, prior)
		})
		if got := readNativeKeys(t, admin, key); got.Count != 1 || got.Kvs[0].Lease != window.LeaseID ||
			!bytes.Equal(got.Kvs[0].Value, claimValue(plan)) || got.Kvs[0].Version != 1 {
			t.Fatal("the successful native CAS did not persist one window-bound Plan claim")
		}
		if err := first.SealConfirmedOnce(t.Context(), window, []ObservationClaim{effect, plan}, result, []uint16{1}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("dependent read and seal require the same accepted ACL result", func(t *testing.T) {
		window := beginNativeObservation(t, first, nativeOpening(t, 2))
		acl := claimNativeObservation(t, first, window, 1, input)
		if err := second.Confirm(t.Context(), window, acl); err != nil {
			t.Fatal(err)
		}
		accepted := sha256.Sum256([]byte("the authenticated ACL outcome"))
		mismatch := sha256.Sum256([]byte("another outcome for the same claim"))
		if err := first.AcceptObservationResult(t.Context(), window, acl, accepted); err != nil {
			t.Fatal(err)
		}
		if _, err := second.ClaimAfterAcceptedObservationResult(t.Context(), window, 2, input, acl, mismatch); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("a different ACL result authorized Plan on another member: %v", err)
		}
		plan := raceNativeObservation(t, first, second, func(journal *EtcdObservationJournal) (ObservationClaim, error) {
			return journal.ClaimAfterAcceptedObservationResult(t.Context(), window, 2, input, acl, accepted)
		})
		claims := []ObservationClaim{acl, plan}
		if err := second.SealConfirmedWithObservationResultOnce(t.Context(), window, claims, result, []uint16{1}, 1, mismatch); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("a different ACL result sealed the native window: %v", err)
		}
		if err := second.SealConfirmedWithObservationResultOnce(t.Context(), window, claims, result, []uint16{1}, 1, accepted); err != nil {
			t.Fatal(err)
		}
		records := readNativeKeys(t, admin, &etcdserverpb.RangeRequest{Key: []byte(second.acceptanceKey(window, 1))})
		if records.Count != 1 || records.Kvs[0].Version != 1 || records.Kvs[0].Lease != window.LeaseID ||
			!bytes.Equal(records.Kvs[0].Value, (observationAcceptedResult{step: 1, digest: accepted}).value(acl)) {
			t.Fatal("accepted ACL result did not retain its exact claim and lease")
		}
	})

	t.Run("lost native opening reply prevents alternate write", func(t *testing.T) {
		journal := cluster.journal(t, []int{0, 1, 2})
		opening := nativeOpening(t, 1)
		alternate := testAlternateOpening(opening, 1)
		epoch := readNativeEpoch(t, journal)
		transact := journal.txn
		attempts := 0
		journal.txn = func(ctx context.Context, request *etcdserverpb.TxnRequest, revision uint64) (bool, error) {
			attempts++
			applied, err := transact(ctx, request, revision)
			if applied && err == nil {
				return false, context.DeadlineExceeded
			}
			return applied, err
		}
		if window, err := journal.BeginAny(t.Context(), []ObservationOpening{opening, alternate}, epoch); !errors.Is(err, ErrObservationUnavailable) ||
			window != (ObservationWindow{}) || attempts != 1 {
			t.Fatalf("lost native acknowledgement allowed an alternate attempt: %d attempts, %v", attempts, err)
		}
		firstSlot := journal.windowKey(ObservationWindow{ObservationOpening: opening})
		if got := readNativeKeys(t, admin, &etcdserverpb.RangeRequest{Key: []byte(firstSlot)}); got.Count != 1 || got.Kvs[0].Lease <= 0 {
			t.Fatal("lost acknowledgement test did not retain its real leased opening")
		}
		secondSlot := journal.windowKey(ObservationWindow{ObservationOpening: alternate})
		if got := readNativeKeys(t, admin, &etcdserverpb.RangeRequest{Key: []byte(secondSlot)}); got.Count != 0 {
			t.Fatal("an uncertain opening created a second native slot")
		}
	})

	t.Run("changed admission and identical restored bytes cannot authorize the old window", func(t *testing.T) {
		epoch := readNativeEpoch(t, first)
		opening := nativeOpening(t, 3)
		window, err := first.Begin(t.Context(), opening, epoch)
		if err != nil {
			t.Fatal(err)
		}
		one := claimNativeObservation(t, first, window, 1, input)
		two := claimNativeObservation(t, second, window, 2, input, one)
		closed := Admission{InstallationID: testInstallation, Generation: original.Generation}
		closedRevision := putNativeAdmission(t, admin, closed)
		if closedRevision <= window.AdmissionRevision {
			t.Fatal("native admission was not advanced")
		}
		if _, err := second.Claim(t.Context(), window, 3, input, []ObservationClaim{one, two}); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("closed admission allowed an in-flight claim: %v", err)
		}
		if _, err := first.ReadEpoch(t.Context()); !errors.Is(err, ErrObservationUnavailable) {
			t.Fatalf("closed admission returned a usable native epoch: %v", err)
		}
		restoredRevision := putNativeAdmission(t, admin, original)
		if restoredRevision <= closedRevision {
			t.Fatal("restored admission must have a later native mod revision")
		}
		if _, err := second.Claim(t.Context(), window, 3, input, []ObservationClaim{one, two}); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("restored admission bytes allowed an old claim: %v", err)
		}
		if got := readNativeKeys(t, admin, nativeWindowRange(first, window)); got.Count != 3 {
			t.Fatalf("epoch rejection mutated the old window: %d records", got.Count)
		}
		freshOpening := nativeOpening(t, 1)
		freshOpening.Slot = 1
		stale := cluster.journal(t, []int{0, 1, 2})
		transact := stale.txn
		attempts := 0
		stale.txn = func(ctx context.Context, request *etcdserverpb.TxnRequest, revision uint64) (bool, error) {
			attempts++
			return transact(ctx, request, revision)
		}
		alternate := testAlternateOpening(freshOpening, 0)
		if _, err := stale.BeginAny(t.Context(), []ObservationOpening{freshOpening, alternate}, epoch); !errors.Is(err, ErrObservationConflict) ||
			attempts != 1 {
			t.Fatalf("restored admission bytes let BeginAny try another epoch: %d attempts, %v", attempts, err)
		}
		readyToSeal := beginNativeObservation(t, first, freshOpening)
		if readyToSeal.AdmissionRevision != restoredRevision {
			t.Fatal("the new opening did not bind the restored mod revision")
		}
		claim := claimNativeObservation(t, second, readyToSeal, 1, input)
		if err := second.Confirm(t.Context(), readyToSeal, claim); err != nil {
			t.Fatal(err)
		}
		next := original
		next.Generation++
		putNativeAdmission(t, admin, next)
		if err := first.AcceptConfirmation(t.Context(), readyToSeal, claim); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("later admitted epoch accepted a stale late check: %v", err)
		}
		if err := first.SealOnce(t.Context(), readyToSeal, []ObservationClaim{claim}, result); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("later admitted epoch allowed a stale seal: %v", err)
		}
		if got := readNativeKeys(t, admin, nativeWindowRange(first, readyToSeal)); got.Count != 3 {
			t.Fatalf("admission change let the stale seal reach storage: %d records", got.Count)
		}
	})

	t.Run("no seal without majority and no resurrection after native restart", func(t *testing.T) {
		opening := nativeOpening(t, 1)
		window := beginNativeObservation(t, first, opening)
		claim := claimNativeObservation(t, second, window, 1, input)
		cluster.StopMember(t, 1)
		cluster.StopMember(t, 2)
		if err := first.SealOnce(t.Context(), window, []ObservationClaim{claim}, result); !errors.Is(err, ErrObservationUnavailable) {
			t.Fatalf("one surviving member acknowledged a native seal: %v", err)
		}
		// A serializable local read is diagnostic only. It must not show a put
		// during the unavailable attempt and grants no authority to proceed.
		key := []byte(first.sealKey(window))
		if got := readNativeKeys(t, admin, &etcdserverpb.RangeRequest{Key: key, Serializable: true}); got.Count != 0 {
			t.Fatal("the minority already exposes an unacknowledged seal")
		}
		cluster.StartMember(t, 1)
		cluster.StartMember(t, 2)
		cluster.WaitHealthy(t)
		cluster.VerifyMembers(t)
		waitNativeWindowGone(t, admin, first, window)
		if err := second.SealOnce(t.Context(), window, []ObservationClaim{claim}, result); !errors.Is(err, ErrObservationInvalid) {
			t.Fatalf("the old window resurrected after restore: %v", err)
		}
		opening.Deadline = testOpening().Deadline
		fresh := beginNativeObservation(t, second, opening)
		confirmed := claimNativeObservation(t, first, fresh, 1, input)
		if err := second.SealOnce(t.Context(), fresh, []ObservationClaim{confirmed}, result); err != nil {
			t.Fatalf("restored quorum could not accept a fresh window: %v", err)
		}
	})
}

func nativeOpening(t *testing.T, steps uint16) ObservationOpening {
	t.Helper()
	opening := testOpening()
	opening.Partition = sha256.Sum256([]byte(t.Name()))
	opening.Steps = steps
	return opening
}

func readNativeEpoch(t *testing.T, journal *EtcdObservationJournal) ObservationEpoch {
	t.Helper()
	epoch, err := journal.ReadEpoch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return epoch
}

func beginNativeObservation(t *testing.T, journal *EtcdObservationJournal, opening ObservationOpening) ObservationWindow {
	t.Helper()
	window, err := journal.Begin(t.Context(), opening, readNativeEpoch(t, journal))
	if err != nil {
		t.Fatal(err)
	}
	return window
}

func claimNativeObservation(t *testing.T, journal *EtcdObservationJournal, window ObservationWindow, step uint16,
	input [sha256.Size]byte, predecessors ...ObservationClaim) ObservationClaim {
	t.Helper()
	claim, err := journal.Claim(t.Context(), window, step, input, predecessors)
	if err != nil {
		t.Fatal(err)
	}
	return claim
}

func raceNativeObservation[T any](t *testing.T, first, second *EtcdObservationJournal,
	attempt func(*EtcdObservationJournal) (T, error)) T {
	t.Helper()
	var wg sync.WaitGroup
	results := make(chan T, 2)
	for _, journal := range []*EtcdObservationJournal{first, second} {
		wg.Go(func() {
			value, err := attempt(journal)
			if err == nil {
				results <- value
			} else if !errors.Is(err, ErrObservationConflict) {
				t.Errorf("another replica returned an unexpected CAS result: %v", err)
			}
		})
	}
	wg.Wait()
	if len(results) != 1 {
		t.Fatalf("expected one native CAS winner, got %d", len(results))
	}
	return <-results
}

func nativeWindowRange(journal *EtcdObservationJournal, window ObservationWindow) *etcdserverpb.RangeRequest {
	key := journal.windowKey(window)
	return &etcdserverpb.RangeRequest{Key: []byte(key), RangeEnd: []byte(key + "0")}
}

func waitNativeWindowGone(t *testing.T, admin etcdserverpb.KVClient, journal *EtcdObservationJournal, window ObservationWindow) {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for {
		if got := readNativeKeys(t, admin, nativeWindowRange(journal, window)); got.Count == 0 {
			return
		}
		if time.Now().After(deadline) || t.Context().Err() != nil {
			t.Fatal("the real etcd lease did not delete the old observation records")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func readNativeKeys(t *testing.T, kv etcdserverpb.KVClient, request *etcdserverpb.RangeRequest) *etcdserverpb.RangeResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	reply, err := kv.Range(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func putNativeAdmission(t *testing.T, admin etcdserverpb.KVClient, admission Admission) uint64 {
	t.Helper()
	return putNativeKey(t, admin, testAdmissionKey, testEtcdRecord(t, admission))
}

func putNativeKey(t *testing.T, kv etcdserverpb.KVClient, key string, value []byte) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	response, err := kv.Put(ctx, &etcdserverpb.PutRequest{Key: []byte(key), Value: value})
	if err != nil {
		t.Fatal(err)
	}
	return uint64(response.Header.Revision)
}

type nativeObservationCluster struct {
	*testetcd.Cluster
	admin *EtcdAdmissionReader
}

func startNativeObservation(t *testing.T) *nativeObservationCluster {
	t.Helper()
	cluster := testetcd.StartObservation(t, testInstallation)
	return &nativeObservationCluster{
		Cluster: cluster, admin: mustTestEtcdReader(t, nativeEtcdConfig(cluster.Administrator(0))),
	}
}

func nativeEtcdConfig(config testetcd.ClientConfig) EtcdConfig {
	result := EtcdConfig{InstallationID: config.InstallationID, Key: config.Key, ClusterID: config.ClusterID,
		RootCAs: config.RootCAs, ClientCertificate: config.ClientCertificate, Timeout: config.Timeout}
	for _, endpoint := range config.Endpoints {
		result.Endpoints = append(result.Endpoints, EtcdEndpoint(endpoint))
	}
	return result
}

func (f *nativeObservationCluster) journal(t *testing.T, order []int) *EtcdObservationJournal {
	t.Helper()
	journal, err := NewEtcdObservationJournal(nativeEtcdConfig(f.Writer(order...)), f.ObservationPrefix(), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	return journal
}
