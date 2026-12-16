// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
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
		return p.KeyOperationID == "" && p.ClientID == "" && p.ExpiresAt == ""
	}
	if !p.AccountConfirmed || !sha256Digest.MatchString(p.KeyIntentDigest) {
		return false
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
	digest := sha256.Sum256([]byte("iori-workload-enrollment/v1\x00" + r.IdempotencyKey))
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
	native := *j.record.NativeRegistration
	previous := native.WorkloadIdentity
	if (previous.AccountStarted && !progress.AccountStarted) || (previous.AccountConfirmed && !progress.AccountConfirmed) {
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
	native.WorkloadIdentity = progress
	next := j.record
	next.NativeRegistration = &native
	if !native.valid(next) {
		return ErrInvalidReceipt
	}
	return j.save(next)
}

// ClearDeniedWorkloadSubmission clears a pending marker after Kaname rejected
// the mutation at its authentication or authorization gate. An accepted
// operation stays bound to its server-assigned ID.
func (j *Journal) ClearDeniedWorkloadSubmission() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file == nil {
		return ErrClosed
	}
	if j.record.NativeRegistration == nil {
		return ErrInvalidRecord
	}
	native := *j.record.NativeRegistration
	progress := &native.WorkloadIdentity
	switch {
	case progress.KeyIntentDigest != "" && progress.KeyOperationID == "":
		progress.KeyIntentDigest = ""
	case progress.AccountStarted && progress.AccountOperationID == "":
		progress.AccountStarted = false
	default:
		return ErrInvalidReceipt
	}
	next := j.record
	next.NativeRegistration = &native
	if !native.valid(next) {
		return ErrInvalidReceipt
	}
	return j.save(next)
}
