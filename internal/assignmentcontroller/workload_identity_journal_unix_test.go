//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/testfs"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestWorkloadIdentityJournalPersistsReservationAndReceipt(t *testing.T) {
	dir, key := t.TempDir(), identityJournalKey()
	ctx := t.Context()
	j := openIdentityTestJournal(t, dir)
	reservation := identityJournalRecord(1)
	if got, err := j.LoadWorkloadIdentity(ctx, key); err != nil || got != nil {
		t.Fatalf("first load = %+v, %v", got, err)
	}
	mustSwapIdentity(t, j, key, nil, &reservation)
	if info, err := os.Stat(j.workloadIdentityPath(key)); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("journal file info = %+v, %v", info, err)
	}
	if other, err := OpenJournal(dir); !errors.Is(err, errJournal) {
		if other != nil {
			_ = other.Close()
		}
		t.Fatalf("second process lock returned %v", err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := j.LoadWorkloadIdentity(ctx, key); got != nil || !errors.Is(err, errJournal) {
		t.Fatalf("closed holder returned %+v, %v", got, err)
	}

	j = openIdentityTestJournal(t, dir)
	if got, err := j.LoadWorkloadIdentity(ctx, key); err != nil || got == nil || *got != reservation {
		t.Fatalf("reservation after restart = %+v, %v", got, err)
	}
	receipt := reservation
	receipt.UID = "service-account-uid"
	changedIntent := receipt
	changedIntent.Marker = identityJournalRecord(2).Marker
	if swapped, err := j.CompareAndSwapWorkloadIdentity(ctx, key, &reservation, &changedIntent); swapped || !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("changed intent accepted: %t, %v", swapped, err)
	}
	mustSwapIdentity(t, j, key, &reservation, &receipt)
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}

	j = openIdentityTestJournal(t, dir)
	if got, err := j.LoadWorkloadIdentity(ctx, key); err != nil || got == nil || *got != receipt {
		t.Fatalf("receipt after restart = %+v, %v", got, err)
	}
	if swapped, err := j.CompareAndSwapWorkloadIdentity(ctx, key, &receipt, nil); swapped || !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("confirmed receipt erased: %t, %v", swapped, err)
	}
	for _, other := range []kubeobserve.WorkloadIdentityKey{
		{ClusterID: key.ClusterID, AccountID: key.AccountID},
		{ClusterID: key.ClusterID, AccountID: "other-account", ApplicationID: key.ApplicationID},
		{ClusterID: "other-cluster", AccountID: key.AccountID, ApplicationID: key.ApplicationID},
	} {
		if got, err := j.LoadWorkloadIdentity(ctx, other); err != nil || got != nil {
			t.Fatalf("record crossed exact key %+v: %+v, %v", other, got, err)
		}
	}
}

func TestWorkloadIdentityJournalDurableReleaseRejectsStaleReservation(t *testing.T) {
	dir, key := t.TempDir(), identityJournalKey()
	j := openIdentityTestJournal(t, dir)
	first, second := identityJournalRecord(1), identityJournalRecord(2)
	mustSwapIdentity(t, j, key, nil, &first)
	mustSwapIdentity(t, j, key, &first, nil)
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	j = openIdentityTestJournal(t, dir)
	if got, err := j.LoadWorkloadIdentity(t.Context(), key); err != nil || got != nil {
		t.Fatalf("released attempt after restart = %+v, %v", got, err)
	}
	mustSwapIdentity(t, j, key, nil, &second)
	stale := first
	stale.UID = "stale-native-uid"
	if swapped, err := j.CompareAndSwapWorkloadIdentity(t.Context(), key, &first, &stale); swapped || err != nil {
		t.Fatalf("stale reservation completed: %t, %v", swapped, err)
	}
	if got, err := j.LoadWorkloadIdentity(t.Context(), key); err != nil || got == nil || *got != second {
		t.Fatalf("winning reservation = %+v, %v", got, err)
	}
}

func TestWorkloadIdentityJournalCompareAndSwapHasOneWinner(t *testing.T) {
	j := openIdentityTestJournal(t, t.TempDir())
	key := identityJournalKey()
	const contenders = 12
	type result struct {
		record  kubeobserve.WorkloadIdentityRecord
		swapped bool
		err     error
	}
	results := make(chan result, contenders)
	start := make(chan struct{})
	for n := range contenders {
		go func() {
			record := identityJournalRecord(n + 1)
			<-start
			swapped, err := j.CompareAndSwapWorkloadIdentity(t.Context(), key, nil, &record)
			results <- result{record: record, swapped: swapped, err: err}
		}()
	}
	close(start)
	var winner *kubeobserve.WorkloadIdentityRecord
	for range contenders {
		next := <-results
		if next.err != nil {
			t.Fatal(next.err)
		}
		if next.swapped {
			if winner != nil {
				t.Fatal("multiple CREATE reservations were acknowledged")
			}
			winner = &next.record
		}
	}
	got, err := j.LoadWorkloadIdentity(t.Context(), key)
	if err != nil || got == nil || winner == nil || *got != *winner {
		t.Fatalf("load = %+v, %v, expected the only winner %+v", got, err, winner)
	}
}

func TestWorkloadIdentityJournalFailsClosedOnNameCollisionAndCorruption(t *testing.T) {
	key := identityJournalKey()
	record := identityJournalRecord(1)
	entry := workloadIdentityJournalEntry{Version: workloadIdentityJournalVersion, Key: key, Record: &record}
	raw, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		raw  []byte
	}{
		{name: "different key at same filename", raw: bytes.Replace(raw, []byte("account-a"), []byte("account-b"), 1)},
		{name: "missing record field", raw: append(bytes.Clone(raw[:bytes.Index(raw, []byte(`,"record":`))]), '}')},
		{name: "different schema", raw: bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":9`), 1)},
		{name: "duplicate field", raw: bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)},
		{name: "noncanonical JSON", raw: append(bytes.Clone(raw), '\n')},
		{name: "malformed durable marker", raw: bytes.Replace(raw, []byte(record.Marker), []byte("spoofed-marker"), 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			j := openIdentityTestJournal(t, t.TempDir())
			path := j.workloadIdentityPath(key)
			if err := trustedfile.WritePrivate(path, test.raw); err != nil {
				t.Fatal(err)
			}
			if got, err := j.LoadWorkloadIdentity(t.Context(), key); got != nil || !errors.Is(err, errRecoveryRequired) {
				t.Fatalf("damaged file reopened: %+v, %v", got, err)
			}
			if swapped, err := j.CompareAndSwapWorkloadIdentity(t.Context(), key, nil, &record); swapped || !errors.Is(err, errRecoveryRequired) {
				t.Fatalf("damaged file overwritten: %t, %v", swapped, err)
			}
			if actual, err := trustedfile.Read(path, maxWorkloadIdentityEntryBytes, true); err != nil || !bytes.Equal(actual, test.raw) {
				t.Fatalf("original damaged bytes changed: %q, %v", actual, err)
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		j := openIdentityTestJournal(t, t.TempDir())
		target := filepath.Join(j.directory, "alternate")
		if err := trustedfile.WritePrivate(target, raw); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, j.workloadIdentityPath(key)); err != nil {
			t.Fatal(err)
		}
		if got, err := j.LoadWorkloadIdentity(t.Context(), key); got != nil || !errors.Is(err, errJournal) {
			t.Fatalf("linked record loaded: %+v, %v", got, err)
		}
	})
}

func TestWorkloadIdentityJournalRejectsReplacedStateDirectory(t *testing.T) {
	dir := filepath.Join(testfs.PrivateDir(t), "journal")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	old := openIdentityTestJournal(t, dir)
	if err := os.Rename(dir, dir+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	current := openIdentityTestJournal(t, dir)
	key, record := identityJournalKey(), identityJournalRecord(1)
	if swapped, err := old.CompareAndSwapWorkloadIdentity(t.Context(), key, nil, &record); swapped || !errors.Is(err, errJournal) {
		t.Fatalf("holder of the old flock wrote in the replacement: %t, %v", swapped, err)
	}
	if got, err := current.LoadWorkloadIdentity(t.Context(), key); got != nil || err != nil {
		t.Fatalf("replacement journal changed: %+v, %v", got, err)
	}
}

func TestWorkloadIdentityJournalCancellationWhileWaiting(t *testing.T) {
	j := openIdentityTestJournal(t, t.TempDir())
	key, record := identityJournalKey(), identityJournalRecord(1)
	j.workloadIdentities <- struct{}{}
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	waiting := make(chan struct{})
	ctx := &identityWaitContext{Context: parent, onDone: sync.OnceFunc(func() { close(waiting) })}
	result := make(chan error, 1)
	go func() {
		swapped, err := j.CompareAndSwapWorkloadIdentity(ctx, key, nil, &record)
		if swapped {
			err = errors.New("canceled compare-and-swap wrote a record")
		}
		result <- err
	}()
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		j.unlockWorkloadIdentity()
		t.Fatal("compare-and-swap did not observe its context while waiting")
	}
	cancel()
	select {
	case err := <-result:
		j.unlockWorkloadIdentity()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled CAS returned %v", err)
		}
	case <-time.After(5 * time.Second):
		j.unlockWorkloadIdentity()
		t.Fatal("canceled compare-and-swap waited for the held journal lock")
	}
	if got, err := j.LoadWorkloadIdentity(ctx, key); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled load returned %+v, %v", got, err)
	}
	if got, err := j.LoadWorkloadIdentity(t.Context(), key); got != nil || err != nil {
		t.Fatalf("canceled operation left a record: %+v, %v", got, err)
	}
}

type identityWaitContext struct {
	context.Context
	onDone func()
}

func (c *identityWaitContext) Done() <-chan struct{} {
	c.onDone()
	return c.Context.Done()
}

func identityJournalRecord(n int) kubeobserve.WorkloadIdentityRecord {
	return kubeobserve.WorkloadIdentityRecord{
		Binding: "sha256:" + strings.Repeat("a", 64),
		AuditID: fmt.Sprintf("674bea1a-8687-4fc3-90ad-3e4786b9%04x", n),
		Marker:  fmt.Sprintf("sha256:%064x", n),
	}
}

func identityJournalKey() kubeobserve.WorkloadIdentityKey {
	return kubeobserve.WorkloadIdentityKey{ClusterID: "cluster-a", AccountID: "account-a", ApplicationID: "iap-00000000000000001"}
}

func openIdentityTestJournal(t *testing.T, dir string) *Journal {
	t.Helper()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	return journal
}

func mustSwapIdentity(t *testing.T, j *Journal, key kubeobserve.WorkloadIdentityKey, previous, next *kubeobserve.WorkloadIdentityRecord) {
	t.Helper()
	if swapped, err := j.CompareAndSwapWorkloadIdentity(t.Context(), key, previous, next); !swapped || err != nil {
		t.Fatalf("compare-and-swap returned %t, %v", swapped, err)
	}
}
