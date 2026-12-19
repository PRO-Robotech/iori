// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type registryStoreFixture struct {
	read func(context.Context) (kubeobserve.ObservationRegistryRecord, error)
	cas  func(context.Context, kubeobserve.ObservationRegistryRecord, string) error
}

func (s registryStoreFixture) Read(ctx context.Context) (kubeobserve.ObservationRegistryRecord, error) {
	return s.read(ctx)
}

func (s registryStoreFixture) CompareAndSwap(ctx context.Context, before kubeobserve.ObservationRegistryRecord, data string) error {
	return s.cas(ctx, before, data)
}

func TestPublishMergesConcurrentEnvironmentsAndSkipsIdenticalWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	first := fixtureBinding(1)
	second := inAccount(fixtureBinding(2), first)
	readInitial := make(chan struct{}, 2)
	release := make(chan struct{})
	var mu sync.Mutex
	var confirmations atomic.Int32
	reads, attempts, writes := 0, 0, 0
	record := kubeobserve.ObservationRegistryRecord{UID: kubeobserve.UID(fixtureUID(100)), ResourceVersion: "version-0", JSON: string(encode(t, New()))}
	store := registryStoreFixture{
		read: func(ctx context.Context) (kubeobserve.ObservationRegistryRecord, error) {
			mu.Lock()
			reads++
			initial := reads <= 2
			copy := record
			mu.Unlock()
			if initial {
				readInitial <- struct{}{}
				select {
				case <-release:
				case <-ctx.Done():
					return kubeobserve.ObservationRegistryRecord{}, ctx.Err()
				}
			}
			return copy, nil
		},
		cas: func(_ context.Context, before kubeobserve.ObservationRegistryRecord, data string) error {
			mu.Lock()
			defer mu.Unlock()
			attempts++
			if before.UID != record.UID || before.ResourceVersion != record.ResourceVersion || before.JSON != record.JSON {
				return kubeobserve.ErrObservationRegistryConflict
			}
			writes++
			record.ResourceVersion = kubeobserve.ResourceVersion("version-" + strconv.Itoa(writes))
			record.JSON = data
			return nil
		},
	}
	confirm := func(context.Context) error { confirmations.Add(1); return nil }
	results := make(chan error, 2)
	go func() { results <- Publish(ctx, store, first, confirm) }()
	go func() { results <- Publish(ctx, store, second, confirm) }()
	for range 2 {
		select {
		case <-readInitial:
		case <-ctx.Done():
			t.Fatal("the two publishers did not both read the initial version")
		}
	}
	close(release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if reads != 3 || attempts != 3 || writes != 2 || confirmations.Load() != 3 {
		t.Fatalf("reads=%d, attempts=%d, writes=%d, confirmations=%d", reads, attempts, writes, confirmations.Load())
	}
	registry, err := Decode([]byte(record.JSON))
	if err != nil {
		t.Fatal(err)
	}
	left, leftOK := lookup(registry, first)
	right, rightOK := lookup(registry, second)
	if !leftOK || !rightOK || left.Tenant.AccountID != right.Tenant.AccountID || left.Tenant.ProjectID == right.Tenant.ProjectID {
		t.Fatalf("concurrent routes lost tenant isolation: %+v / %+v", left.Tenant, right.Tenant)
	}
	if err := Publish(ctx, store, first, confirm); err != nil || reads != 4 || attempts != 3 || confirmations.Load() != 4 {
		t.Fatalf("repeated publication: reads=%d, attempts=%d, confirmations=%d, err=%v", reads, attempts, confirmations.Load(), err)
	}
}

func TestPublishRetriesOnlyFreshConflicts(t *testing.T) {
	closed := errors.New("assignment closed")
	denied := errors.New("update forbidden")
	for _, tc := range []struct {
		name               string
		repeatedVersion    bool
		replacedUID        bool
		casError           error
		closeAfterConflict bool
		want               error
		reads, writes      int
		checks             int
	}{
		{name: "bounded conflicts", casError: kubeobserve.ErrObservationRegistryConflict, want: kubeobserve.ErrObservationRegistryConflict, reads: 3, writes: 3, checks: 3},
		{name: "stale reread", repeatedVersion: true, casError: kubeobserve.ErrObservationRegistryConflict, want: kubeobserve.ErrInvalidResponse, reads: 2, writes: 1, checks: 1},
		{name: "different lifetime", replacedUID: true, casError: kubeobserve.ErrObservationRegistryConflict, want: kubeobserve.ErrInvalidResponse, reads: 2, writes: 1, checks: 1},
		{name: "assignment closes", closeAfterConflict: true, casError: kubeobserve.ErrObservationRegistryConflict, want: closed, reads: 2, writes: 1, checks: 2},
		{name: "access denied", casError: denied, want: denied, reads: 1, writes: 1, checks: 1},
		{name: "logical conflict", casError: ErrConflict, want: ErrConflict, reads: 1, writes: 1, checks: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads, writes, checks int
			empty := string(encode(t, New()))
			store := registryStoreFixture{
				read: func(context.Context) (kubeobserve.ObservationRegistryRecord, error) {
					reads++
					uid, version := fixtureUID(100), strconv.Itoa(reads)
					if tc.repeatedVersion {
						version = "first-version"
					}
					if tc.replacedUID && reads > 1 {
						uid = fixtureUID(101)
					}
					return kubeobserve.ObservationRegistryRecord{UID: kubeobserve.UID(uid), ResourceVersion: kubeobserve.ResourceVersion(version), JSON: empty}, nil
				},
				cas: func(context.Context, kubeobserve.ObservationRegistryRecord, string) error {
					writes++
					return tc.casError
				},
			}
			err := Publish(t.Context(), store, fixtureBinding(1), func(context.Context) error {
				checks++
				if tc.closeAfterConflict && checks > 1 {
					return closed
				}
				return nil
			})
			if !errors.Is(err, tc.want) || reads != tc.reads || writes != tc.writes || checks != tc.checks {
				t.Fatalf("err=%v, reads=%d, updates=%d, checks=%d", err, reads, writes, checks)
			}
		})
	}
}

func TestPublishCancellationAndInvalidSnapshotPreventUpdate(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		beforeRead            bool
		duringWrite           bool
		invalidData           bool
		want                  error
		reads, writes, checks int
	}{
		{name: "before read", beforeRead: true, want: context.Canceled},
		{name: "after confirmation", want: context.Canceled, reads: 1, checks: 1},
		{name: "during update conflict", duringWrite: true, want: context.Canceled, reads: 1, writes: 1, checks: 1},
		{name: "missing baseline", invalidData: true, want: ErrInvalid, reads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			data := string(encode(t, New()))
			if tc.invalidData {
				data = ""
			}
			var reads, writes, checks int
			store := registryStoreFixture{
				read: func(context.Context) (kubeobserve.ObservationRegistryRecord, error) {
					reads++
					return kubeobserve.ObservationRegistryRecord{UID: kubeobserve.UID(fixtureUID(100)), ResourceVersion: "first-version", JSON: data}, nil
				},
				cas: func(context.Context, kubeobserve.ObservationRegistryRecord, string) error {
					writes++
					cancel()
					return kubeobserve.ErrObservationRegistryConflict
				},
			}
			if tc.beforeRead {
				cancel()
			}
			err := Publish(ctx, store, fixtureBinding(1), func(context.Context) error {
				checks++
				if !tc.duringWrite {
					cancel()
				}
				return nil
			})
			if !errors.Is(err, tc.want) || reads != tc.reads || writes != tc.writes || checks != tc.checks {
				t.Fatalf("err=%v, reads=%d, writes=%d, checks=%d", err, reads, writes, checks)
			}
		})
	}
}
