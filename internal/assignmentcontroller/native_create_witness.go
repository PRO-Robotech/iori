// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	nativeCreateWitnessVersion = 1
	nativeCreateClosureVersion = 1
	maxNativeCreateWitnessSize = 1024
)

type nativeCreateWitness struct {
	Version        int             `json:"version"`
	PreparedDigest string          `json:"preparedDigest"`
	ReviewUID      string          `json:"reviewUid"`
	CandidateUID   kubeobserve.UID `json:"candidateUid"`
	AdmittedUnix   int64           `json:"admittedUnix"`
}

type nativeCreateClosure struct {
	Version        int    `json:"version"`
	Decision       string `json:"decision"`
	PreparedDigest string `json:"preparedDigest"`
	ExpiresUnix    int64  `json:"expiresUnix"`
}

// RecordNativeCreateWitness records the verified real admission decision before
// replying Allow. The caller authenticates the review, checks fresh authority
// and the armed receipt, and skips this operation on dry-run. Only an identical
// candidate and review round trip can reuse an existing witness.
func RecordNativeCreateWitness(ctx context.Context, directory string, prepared kubeobserve.PreparedWorkloadCreate,
	reviewUID string, candidateUID kubeobserve.UID,
) error {
	return recordNativeCreateWitness(ctx, directory, prepared, reviewUID, candidateUID, time.Now)
}

func recordNativeCreateWitness(ctx context.Context, directory string, prepared kubeobserve.PreparedWorkloadCreate,
	reviewUID string, candidateUID kubeobserve.UID, now func() time.Time,
) error {
	return JournalAccessAt(directory).recordNativeCreateWitness(ctx, prepared, reviewUID, candidateUID, now)
}

func (a JournalAccess) RecordNativeCreateWitness(ctx context.Context, prepared kubeobserve.PreparedWorkloadCreate,
	reviewUID string, candidateUID kubeobserve.UID,
) error {
	return a.recordNativeCreateWitness(ctx, prepared, reviewUID, candidateUID, time.Now)
}

func (a JournalAccess) recordNativeCreateWitness(ctx context.Context, prepared kubeobserve.PreparedWorkloadCreate,
	reviewUID string, candidateUID kubeobserve.UID, now func() time.Time,
) error {
	if !nativeCreateWitnessContext(ctx, a.directory) || !jwsv1.ValidJTI(reviewUID) || !jwsv1.ValidJTI(string(candidateUID)) {
		return errRecoveryRequired
	}
	path, digest, err := nativeCreateWitnessBinding(a.directory, prepared)
	if err != nil {
		return err
	}
	admitted := now()
	if !prepared.ReadyAt(admitted) || admitted.Unix() <= 0 || ctx.Err() != nil {
		return errRecoveryRequired
	}
	witness := nativeCreateWitness{
		Version: nativeCreateWitnessVersion, PreparedDigest: digest, ReviewUID: reviewUID,
		CandidateUID: candidateUID, AdmittedUnix: admitted.Unix(),
	}
	raw, err := json.Marshal(witness)
	if err != nil {
		return errJournal
	}
	err = a.create(path, raw)
	if errors.Is(err, trustedfile.ErrExists) {
		existing, err := a.loadNativeCreateWitness(path, digest, prepared, now())
		if err != nil || existing.ReviewUID != reviewUID || existing.CandidateUID != candidateUID {
			return errRecoveryRequired
		}
	} else if err != nil {
		return errJournal
	}
	if ctx.Err() != nil || !prepared.ReadyAt(now()) {
		return errRecoveryRequired
	}
	return nil
}

// CloseExpiredNativeCreate durably closes the exact expired preparation from
// the controller's journal. The closure and admission witness compete for the
// same write-once entry, so only a closure can prove that admission was fenced.
func CloseExpiredNativeCreate(ctx context.Context, directory string, prepared kubeobserve.PreparedWorkloadCreate) error {
	return closeExpiredNativeCreate(ctx, directory, prepared, time.Now)
}

func closeExpiredNativeCreate(ctx context.Context, directory string, prepared kubeobserve.PreparedWorkloadCreate, now func() time.Time) error {
	return JournalAccessAt(directory).closeExpiredNativeCreate(ctx, prepared, now)
}

func (a JournalAccess) CloseExpiredNativeCreate(ctx context.Context, prepared kubeobserve.PreparedWorkloadCreate) error {
	return a.closeExpiredNativeCreate(ctx, prepared, time.Now)
}

func (a JournalAccess) closeExpiredNativeCreate(ctx context.Context, prepared kubeobserve.PreparedWorkloadCreate, now func() time.Time) error {
	if !nativeCreateWitnessContext(ctx, a.directory) {
		return errRecoveryRequired
	}
	path, digest, err := nativeCreateWitnessBinding(a.directory, prepared)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(nativeCreateClosure{
		Version: nativeCreateClosureVersion, Decision: "closed-without-admission",
		PreparedDigest: digest, ExpiresUnix: prepared.ExpiresUnix,
	})
	if err != nil {
		return errJournal
	}
	if now().Unix() < prepared.ExpiresUnix || ctx.Err() != nil {
		return errRecoveryRequired
	}
	// CreatePrivate synchronizes the directory even when a concurrent write wins.
	if err := a.create(path, raw); err != nil && !errors.Is(err, trustedfile.ErrExists) {
		return errJournal
	}
	existing, err := a.read(path, maxNativeCreateWitnessSize)
	if err != nil || !bytes.Equal(existing, raw) || now().Unix() < prepared.ExpiresUnix || ctx.Err() != nil {
		return errRecoveryRequired
	}
	return nil
}

// ReadNativeCreateWitness returns the candidate of the exact prepared attempt,
// including after its admission window expires. The caller must independently
// verify that this lifetime exists in Kubernetes with the expected provenance.
func ReadNativeCreateWitness(ctx context.Context, directory string, prepared kubeobserve.PreparedWorkloadCreate) (kubeobserve.UID, error) {
	return JournalAccessAt(directory).ReadNativeCreateWitness(ctx, prepared)
}

func (a JournalAccess) ReadNativeCreateWitness(ctx context.Context, prepared kubeobserve.PreparedWorkloadCreate) (kubeobserve.UID, error) {
	if !nativeCreateWitnessContext(ctx, a.directory) {
		return "", errRecoveryRequired
	}
	path, digest, err := nativeCreateWitnessBinding(a.directory, prepared)
	if err != nil {
		return "", err
	}
	witness, err := a.loadNativeCreateWitness(path, digest, prepared, time.Now())
	if err != nil || ctx.Err() != nil {
		return "", errRecoveryRequired
	}
	return witness.CandidateUID, nil
}

func nativeCreateWitnessContext(ctx context.Context, directory string) bool {
	return ctx != nil && ctx.Err() == nil && filepath.IsAbs(directory) && filepath.Clean(directory) == directory && directory != "/"
}

func nativeCreateWitnessBinding(directory string, prepared kubeobserve.PreparedWorkloadCreate) (path, digest string, err error) {
	if !prepared.Valid() {
		return "", "", errRecoveryRequired
	}
	key := strings.Join([]string{prepared.Key.ClusterID, prepared.Key.Kind, prepared.Key.Namespace,
		prepared.Key.Name, prepared.Key.Marker, prepared.AuditID}, "\x00")
	pathHash := sha256.Sum256([]byte("iori/native-create-witness/path/v1\x00" + key))
	path = filepath.Join(directory, "native-create-witness-"+hex.EncodeToString(pathHash[:])+".json")
	encoded, err := json.Marshal(prepared)
	if err != nil {
		return "", "", errJournal
	}
	preparedHash := sha256.Sum256(append([]byte("iori/native-create-witness/prepared/v1\x00"), encoded...))
	return path, "sha256:" + hex.EncodeToString(preparedHash[:]), nil
}

func (a JournalAccess) loadNativeCreateWitness(path, digest string, prepared kubeobserve.PreparedWorkloadCreate, now time.Time) (nativeCreateWitness, error) {
	var witness nativeCreateWitness
	raw, err := a.read(path, maxNativeCreateWitnessSize)
	if err != nil || json.Unmarshal(raw, &witness) != nil {
		return nativeCreateWitness{}, errRecoveryRequired
	}
	if witness.Version != nativeCreateWitnessVersion || witness.PreparedDigest != digest ||
		!jwsv1.ValidJTI(witness.ReviewUID) || !jwsv1.ValidJTI(string(witness.CandidateUID)) ||
		witness.AdmittedUnix <= 0 || witness.AdmittedUnix > now.Unix() ||
		!prepared.ReadyAt(time.Unix(witness.AdmittedUnix, 0)) {
		return nativeCreateWitness{}, errRecoveryRequired
	}
	encoded, err := json.Marshal(witness)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nativeCreateWitness{}, errRecoveryRequired
	}
	return witness, nil
}
