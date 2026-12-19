// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

// WorkloadIdentityProgress holds the public coordinates of Kaname issuance and
// the terminal Iori enrollment. It carries no bearer credentials.
type WorkloadIdentityProgress struct {
	AccountStarted        bool   `json:"accountStarted,omitempty"`
	AccountOperationID    string `json:"accountOperationId,omitempty"`
	ServiceAccountID      string `json:"serviceAccountId,omitempty"`
	AccountConfirmed      bool   `json:"accountConfirmed,omitempty"`
	KeyIntentDigest       string `json:"keyIntentDigest,omitempty"`
	KeyOperationID        string `json:"keyOperationId,omitempty"`
	ClientID              string `json:"clientId,omitempty"`
	AbortedKeyOperationID string `json:"abortedKeyOperationId,omitempty"`
	AbortedClientID       string `json:"abortedClientId,omitempty"`
	ExpiresAt             string `json:"expiresAt,omitempty"`
	EnrollmentOperationID string `json:"enrollmentOperationId,omitempty"`
}

func (p WorkloadIdentityProgress) valid(r Record, n NativeRegistration) bool {
	if p == (WorkloadIdentityProgress{}) {
		return true
	}
	if r.Kind != ReserveApplication || r.Receipt == nil || n.Application.OperationID == "" || n.Environment.OperationID == "" ||
		n.Pin.WorkloadTrustDigest == "" || !p.AccountStarted {
		return false
	}
	if p.EnrollmentOperationID != "" && (p.ExpiresAt == "" || !ids.IsValid(p.EnrollmentOperationID, "ior") ||
		p.EnrollmentOperationID == r.Receipt.OperationID || p.EnrollmentOperationID == n.Application.OperationID ||
		p.EnrollmentOperationID == n.Environment.OperationID) {
		return false
	}
	if p.AccountOperationID == "" {
		return p == (WorkloadIdentityProgress{AccountStarted: true})
	}
	if !ids.IsValid(p.AccountOperationID, "iop") || !ids.IsValid(p.ServiceAccountID, "sva") {
		return false
	}
	if p.KeyIntentDigest == "" {
		return p.KeyOperationID == "" && p.ClientID == "" && p.ExpiresAt == "" &&
			p.AbortedKeyOperationID == "" && p.AbortedClientID == ""
	}
	if !p.AccountConfirmed || !sha256Digest.MatchString(p.KeyIntentDigest) {
		return false
	}
	if p.AbortedKeyOperationID != "" || p.AbortedClientID != "" {
		if !ids.IsValid(p.AbortedKeyOperationID, "iop") || p.AbortedKeyOperationID == p.AccountOperationID ||
			p.AbortedKeyOperationID == p.KeyOperationID || !ids.IsValid(p.AbortedClientID, "soc") || p.AbortedClientID == p.ClientID {
			return false
		}
	}
	if p.KeyOperationID == "" {
		return p.ClientID == "" && p.ExpiresAt == ""
	}
	if !ids.IsValid(p.KeyOperationID, "iop") || p.KeyOperationID == p.AccountOperationID || !ids.IsValid(p.ClientID, "soc") {
		return false
	}
	if p.ExpiresAt == "" {
		return true
	}
	expires, err := time.Parse(time.RFC3339Nano, p.ExpiresAt)
	return err == nil && !expires.IsZero() && expires.UTC().Format(time.RFC3339Nano) == p.ExpiresAt
}

// WorkloadEnrollmentKey derives a separate mutation key from the original
// reservation. Missing replies and process restarts retain the same key.
func (r Record) WorkloadEnrollmentKey() (string, error) {
	native := r.NativeRegistration
	if native == nil || native.WorkloadIdentity.ExpiresAt == "" || !native.valid(r) || !idempotencyKey.MatchString(r.IdempotencyKey) {
		return "", ErrInvalidRecord
	}
	digest := sha256.Sum256([]byte("iori-workload-enrollment/v1\x00" + r.nativeMutationSeed()))
	return "workload-" + hex.EncodeToString(digest[:]), nil
}

// SaveWorkloadIdentity preserves every previously observed operation
// coordinate. A resumed process may continue exactly where the original
// process stopped.
func (j *Journal) SaveWorkloadIdentity(progress WorkloadIdentityProgress) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return ErrClosed
	}
	if j.record.NativeRegistration == nil || j.record.Receipt == nil {
		return ErrInvalidRecord
	}
	previous := j.record.NativeRegistration.WorkloadIdentity
	if (previous.AccountStarted && !progress.AccountStarted) || (previous.AccountConfirmed && !progress.AccountConfirmed) {
		return ErrInvalidReceipt
	}
	if previous.AbortedKeyOperationID != progress.AbortedKeyOperationID || previous.AbortedClientID != progress.AbortedClientID {
		return ErrInvalidReceipt
	}
	for _, pair := range [][2]string{
		{previous.AccountOperationID, progress.AccountOperationID},
		{previous.ServiceAccountID, progress.ServiceAccountID},
		{previous.KeyIntentDigest, progress.KeyIntentDigest},
		{previous.KeyOperationID, progress.KeyOperationID},
		{previous.ClientID, progress.ClientID},
		{previous.ExpiresAt, progress.ExpiresAt},
		{previous.EnrollmentOperationID, progress.EnrollmentOperationID},
	} {
		if pair[0] != "" && pair[0] != pair[1] {
			return ErrInvalidReceipt
		}
	}
	if previous == progress {
		return nil
	}
	return j.saveWorkloadIdentity(progress)
}

// BeginWorkloadKeyReplacement records the terminal abort and marks the
// replacement submission as pending in the same write, before its POST.
func (j *Journal) BeginWorkloadKeyReplacement(proof *ioriclient.WorkloadFederationAbort) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return ErrClosed
	}
	native := j.record.NativeRegistration
	if native == nil || j.record.Receipt == nil {
		return ErrInvalidRecord
	}
	progress := native.WorkloadIdentity
	if progress.KeyOperationID == "" || progress.ExpiresAt != "" || progress.AbortedKeyOperationID != "" || proof == nil {
		return ErrInvalidReceipt
	}
	ticket := ioriclient.WorkloadFederationTicket{
		Origin: native.Pin.Origin, SubjectID: j.record.Actor.SubjectID,
		IntentDigest: progress.KeyIntentDigest, OperationID: progress.KeyOperationID, ClientID: progress.ClientID,
	}
	if !proof.Confirms(ticket) {
		return ErrInvalidReceipt
	}
	progress.AbortedKeyOperationID, progress.AbortedClientID = progress.KeyOperationID, progress.ClientID
	progress.KeyOperationID, progress.ClientID = "", ""
	return j.saveWorkloadIdentity(progress)
}

// ClearDeniedWorkloadSubmission clears a pending marker after Kaname rejected
// the mutation at its authentication or authorization gate. A denied
// replacement restores the original operation and client coordinates.
func (j *Journal) ClearDeniedWorkloadSubmission() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return ErrClosed
	}
	if j.record.NativeRegistration == nil {
		return ErrInvalidRecord
	}
	progress := j.record.NativeRegistration.WorkloadIdentity
	switch {
	case progress.AbortedKeyOperationID != "" && progress.KeyOperationID == "":
		progress.KeyOperationID, progress.ClientID = progress.AbortedKeyOperationID, progress.AbortedClientID
		progress.AbortedKeyOperationID, progress.AbortedClientID = "", ""
	case progress.KeyIntentDigest != "" && progress.KeyOperationID == "":
		progress.KeyIntentDigest = ""
	case progress.AccountStarted && progress.AccountOperationID == "":
		progress.AccountStarted = false
	default:
		return ErrInvalidReceipt
	}
	return j.saveWorkloadIdentity(progress)
}

func (j *Journal) saveWorkloadIdentity(progress WorkloadIdentityProgress) error {
	native := *j.record.NativeRegistration
	native.WorkloadIdentity = progress
	next := j.record
	next.NativeRegistration = &native
	if !native.valid(next) {
		return ErrInvalidReceipt
	}
	return j.save(next)
}
