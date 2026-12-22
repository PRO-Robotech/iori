//go:build unix && !aix && !solaris

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/testfs"
)

const (
	witnessReviewUID      = "a1ec5650-9d00-4c5e-a881-b20fe6c6e655"
	witnessOtherReviewUID = "59fe2101-9dbe-4cd4-b264-d4149219a3c4"
	witnessCandidate      = kubeobserve.UID("c5612349-9e1e-4d3e-b72b-9754081ddec0")
	witnessOtherCandidate = kubeobserve.UID("623b04f2-bdc1-4610-8eff-644ecc94e30d")
)

func TestNativeCreateWitnessSurvivesRestartAndExpiredPreparation(t *testing.T) {
	volume := testfs.PrivateDir(t)
	directory := filepath.Join(volume, "journal")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	journal := openIdentityTestJournal(t, directory)
	prepared := preparedIdentityFixture(t, identityJournalKey(), identityJournalRecord(1))
	admitted := time.Now().Truncate(time.Second).Add(-time.Minute)
	prepared.ExpiresUnix = admitted.Add(10 * time.Second).Unix()
	if err := recordNativeCreateWitness(t.Context(), directory, prepared, witnessReviewUID, witnessCandidate,
		func() time.Time { return admitted }); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(volume, 0777); err != nil {
		t.Fatal(err)
	}
	current, err := OpenJournalVolume(volume)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	access := current.Access()
	if uid, err := access.ReadNativeCreateWitness(t.Context(), prepared); uid != witnessCandidate || err != nil {
		t.Fatalf("expired preparation witness = %q, %v", uid, err)
	}
	if err := access.RecordNativeCreateWitness(t.Context(), prepared, witnessReviewUID, witnessCandidate); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("expired preparation was admitted again: %v", err)
	}
	previous := filepath.Join(volume, "detached")
	if err := os.Rename(directory, previous); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(previous, directory); err != nil {
		t.Fatal(err)
	}
	if uid, err := access.ReadNativeCreateWitness(t.Context(), prepared); uid != "" || err == nil {
		t.Fatal("admission read accepted a displaced journal")
	}
}

func TestNativeCreateWitnessWritesOnceAcrossConcurrentReviews(t *testing.T) {
	ctx := t.Context()
	volume := t.TempDir()
	if err := os.Chmod(volume, 0777); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournalVolume(volume)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	access := journal.Access()
	prepared := preparedIdentityFixture(t, identityJournalKey(), identityJournalRecord(1))
	type result struct {
		candidate kubeobserve.UID
		err       error
	}
	start, done := make(chan struct{}), make(chan result, 2)
	for _, candidate := range []kubeobserve.UID{witnessCandidate, witnessOtherCandidate} {
		go func() {
			<-start
			done <- result{candidate, access.RecordNativeCreateWitness(ctx, prepared, witnessReviewUID, candidate)}
		}()
	}
	close(start)
	var winner kubeobserve.UID
	for range 2 {
		result := <-done
		switch {
		case result.err == nil && winner == "":
			winner = result.candidate
		case errors.Is(result.err, errRecoveryRequired):
		default:
			t.Fatalf("unexpected witness result for %q: %v", result.candidate, result.err)
		}
	}
	if winner == "" {
		t.Fatal("both candidate writes failed")
	}
	if err := access.RecordNativeCreateWitness(ctx, prepared, witnessReviewUID, winner); err != nil {
		t.Fatalf("same admission round trip was not idempotent: %v", err)
	}
	if err := access.RecordNativeCreateWitness(ctx, prepared, witnessOtherReviewUID, winner); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("different admission round trip was accepted: %v", err)
	}
	if uid, err := access.ReadNativeCreateWitness(ctx, prepared); uid != winner || err != nil {
		t.Fatalf("winning witness changed: %q, %v", uid, err)
	}
}

func TestNativeCreateWitnessRejectsMissingCorruptAndMismatchedState(t *testing.T) {
	ctx := t.Context()
	directory := testfs.PrivateDir(t)
	prepared := preparedIdentityFixture(t, identityJournalKey(), identityJournalRecord(1))
	if uid, err := ReadNativeCreateWitness(ctx, directory, prepared); uid != "" || !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("missing witness = %q, %v", uid, err)
	}
	if err := RecordNativeCreateWitness(ctx, directory, prepared, witnessReviewUID, "noncanonical-uid"); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("noncanonical candidate was allowed: %v", err)
	}
	if err := RecordNativeCreateWitness(ctx, directory, prepared, witnessReviewUID, witnessCandidate); err != nil {
		t.Fatal(err)
	}
	changedScope := prepared
	changedScope.Scope.Address.ProjectID = "other-project"
	if uid, err := ReadNativeCreateWitness(ctx, directory, changedScope); uid != "" || !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("modified prepared scope used the witness: %q, %v", uid, err)
	}
	path, digest, err := nativeCreateWitnessBinding(directory, prepared)
	if err != nil {
		t.Fatal(err)
	}
	witness, err := JournalAccessAt(directory).loadNativeCreateWitness(path, digest, prepared, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	witness.AdmittedUnix = prepared.ExpiresUnix
	corrupt, err := json.Marshal(witness)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	if uid, err := ReadNativeCreateWitness(ctx, directory, prepared); uid != "" || !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("invalid witness admission time was accepted: %q, %v", uid, err)
	}
	if err := RecordNativeCreateWitness(ctx, directory, prepared, witnessReviewUID, witnessCandidate); !errors.Is(err, errRecoveryRequired) {
		t.Fatalf("invalid witness could be overwritten: %v", err)
	}
}
