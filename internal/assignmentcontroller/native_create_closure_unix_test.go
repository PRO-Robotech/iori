//go:build unix && !aix && !solaris

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestCloseExpiredNativeCreateFencesAdmission(t *testing.T) {
	directory, prepared, expires := nativeCreateClosureFixture(t)
	ctx := t.Context()
	for _, active := range []time.Time{expires.Add(-time.Hour), expires.Add(-time.Nanosecond)} {
		if err := closeExpiredNativeCreate(ctx, directory, prepared, func() time.Time { return active }); !errors.Is(err, errRecoveryRequired) {
			t.Fatalf("early close at %v: %v", active, err)
		}
	}
	path, _, err := nativeCreateWitnessBinding(directory, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("early close published a record: %v", err)
	}
	if err := closeExpiredNativeCreate(ctx, directory, prepared, func() time.Time { return expires }); err != nil {
		t.Fatalf("close at expiry: %v", err)
	}
	if err := CloseExpiredNativeCreate(ctx, directory, prepared); err != nil {
		t.Fatalf("close retry: %v", err)
	}
	changed := prepared
	changed.Scope.Revision++
	if err := CloseExpiredNativeCreate(ctx, directory, changed); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("closure reused with a different preparation: %v", err)
	}
	if err := recordNativeCreateWitness(ctx, directory, prepared, witnessReviewUID, witnessCandidate,
		func() time.Time { return expires.Add(-time.Nanosecond) }); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("closed preparation recorded an admission witness: %v", err)
	}
	if uid, err := ReadNativeCreateWitness(ctx, directory, prepared); uid != "" || !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("closed preparation returned witness %q, %v", uid, err)
	}
}

func TestCloseExpiredNativeCreatePreservesAdmissionWitness(t *testing.T) {
	directory, prepared, expires := nativeCreateClosureFixture(t)
	ctx := t.Context()
	if err := recordNativeCreateWitness(ctx, directory, prepared, witnessReviewUID, witnessCandidate,
		func() time.Time { return expires.Add(-time.Nanosecond) }); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := CloseExpiredNativeCreate(ctx, directory, prepared); !errors.Is(err, errRecoveryRequired) {
			t.Fatalf("close accepted an admission witness: %v", err)
		}
	}
	if uid, err := ReadNativeCreateWitness(ctx, directory, prepared); uid != witnessCandidate || err != nil {
		t.Fatalf("admission witness changed to %q, %v", uid, err)
	}
}

func TestCloseExpiredNativeCreateRacesAdmissionAtExpiry(t *testing.T) {
	for range 8 {
		directory, prepared, expires := nativeCreateClosureFixture(t)
		ctx := t.Context()
		start := make(chan struct{})
		admitted, closed := make(chan error, 1), make(chan error, 1)
		go func() {
			<-start
			admitted <- recordNativeCreateWitness(ctx, directory, prepared, witnessReviewUID, witnessCandidate,
				func() time.Time { return expires.Add(-time.Nanosecond) })
		}()
		go func() {
			<-start
			closed <- closeExpiredNativeCreate(ctx, directory, prepared, func() time.Time { return expires })
		}()
		close(start)
		admitErr, closeErr := <-admitted, <-closed
		uid, readErr := ReadNativeCreateWitness(ctx, directory, prepared)
		switch {
		case admitErr == nil && errors.Is(closeErr, errRecoveryRequired):
			if uid != witnessCandidate || readErr != nil {
				t.Fatalf("winning admission witness = %q, %v", uid, readErr)
			}
		case closeErr == nil && errors.Is(admitErr, errRecoveryRequired):
			if uid != "" || !errors.Is(readErr, errRecoveryRequired) {
				t.Fatalf("winning closure returned witness %q, %v", uid, readErr)
			}
		default:
			t.Fatalf("want exactly one durable winner, admission = %v, close = %v", admitErr, closeErr)
		}
	}
}

func TestCloseExpiredNativeCreateRejectsInvalidOrUnavailableState(t *testing.T) {
	directory, prepared, _ := nativeCreateClosureFixture(t)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	invalid := prepared
	invalid.ObjectDigest = ""
	for _, test := range []struct {
		name      string
		ctx       context.Context
		directory string
		prepared  kubeobserve.PreparedWorkloadCreate
		want      error
	}{
		{"nil context", nil, directory, prepared, errRecoveryRequired},
		{"canceled context", canceled, directory, prepared, errRecoveryRequired},
		{"invalid preparation", t.Context(), directory, invalid, errRecoveryRequired},
		{"relative directory", t.Context(), "relative", prepared, errRecoveryRequired},
		{"missing directory", t.Context(), filepath.Join(directory, "missing"), prepared, errJournal},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := CloseExpiredNativeCreate(test.ctx, test.directory, test.prepared); !errors.Is(err, test.want) {
				t.Fatalf("close = %v, want %v", err, test.want)
			}
		})
	}
	if entries, err := os.ReadDir(directory); len(entries) != 0 || err != nil {
		t.Fatalf("invalid close wrote to the directory: %v, %v", entries, err)
	}
}

func TestCloseExpiredNativeCreateRejectsUntrustedOrDamagedEntries(t *testing.T) {
	root, prepared, expires := nativeCreateClosureFixture(t)
	ctx := t.Context()
	if err := CloseExpiredNativeCreate(ctx, root, prepared); err != nil {
		t.Fatal(err)
	}
	original, _, err := nativeCreateWitnessBinding(root, prepared)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		raw  []byte
		mode os.FileMode
	}{
		{"foreign", []byte(`{"some":"other entry"}`), 0600},
		{"truncated", []byte(`{"version":`), 0600},
		{"noncanonical", append(bytes.Clone(raw), '\n'), 0600},
		{"wrong version", bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":0`), 1), 0600},
		{"wrong expiry", bytes.Replace(raw, []byte(fmt.Sprintf(`"expiresUnix":%d`, expires.Unix())), []byte(`"expiresUnix":1`), 1), 0600},
		{"public", raw, 0644},
		{"symlink", nil, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := filepath.Join(root, test.name)
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(directory, filepath.Base(original))
			if test.mode == 0 {
				if err := os.Symlink(original, path); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(path, test.raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, test.mode); err != nil {
					t.Fatal(err)
				}
			}
			if err := CloseExpiredNativeCreate(ctx, directory, prepared); !errors.Is(err, errRecoveryRequired) {
				t.Fatalf("close accepted the existing entry: %v", err)
			}
			if test.mode == 0 {
				if got, err := os.Readlink(path); got != original || err != nil {
					t.Fatalf("close changed the symlink: %q, %v", got, err)
				}
			} else if got, err := os.ReadFile(path); !bytes.Equal(got, test.raw) || err != nil {
				t.Fatalf("close changed the existing entry: %v", err)
			}
		})
	}
}

func TestCloseExpiredNativeCreateChecksCancellationAfterPublication(t *testing.T) {
	directory, prepared, expires := nativeCreateClosureFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	checkedExpiry := false
	if err := closeExpiredNativeCreate(ctx, directory, prepared, func() time.Time {
		if checkedExpiry {
			cancel()
		}
		checkedExpiry = true
		return expires
	}); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("close returned success after cancellation: %v", err)
	}
	if err := CloseExpiredNativeCreate(t.Context(), directory, prepared); err != nil {
		t.Fatalf("retry could not reuse durable closure: %v", err)
	}
}

func nativeCreateClosureFixture(t *testing.T) (string, kubeobserve.PreparedWorkloadCreate, time.Time) {
	t.Helper()
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prepared := preparedIdentityFixture(t, identityJournalKey(), identityJournalRecord(1))
	expires := time.Now().Add(-time.Minute).Truncate(time.Second)
	prepared.ExpiresUnix = expires.Unix()
	return directory, prepared, expires
}
