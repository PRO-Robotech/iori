// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type CNPGMigrationApprovalReceipt struct {
	Approval  CNPGMigrationApproval
	Signature []byte
}

// ValidForLease checks the original human statement and the immutable lease
// keys. The caller separately confirms the live lease, Job and Pod.
func (r CNPGMigrationApprovalReceipt) ValidForLease(key ed25519.PublicKey, lease CNPGMigrationLeaseRequest, now time.Time) bool {
	approval := r.Approval
	message, err := CNPGMigrationApprovalMessage(approval)
	if !lease.Valid() || err != nil || len(key) != ed25519.PublicKeySize || now.Before(approval.IssuedAt) ||
		!now.Before(approval.ExpiresAt) || approval.Target.Database != lease.Key.Database || approval.Target.Job.Key != lease.Job ||
		approval.DecisionID != lease.Key.DecisionID || !approval.ExpiresAt.Equal(lease.ExpiresAt) || !ed25519.Verify(key, message, r.Signature) {
		return false
	}
	return domainDigest(cnpgMigrationApprovalDomain, message[len(cnpgMigrationApprovalDomain)+1:]) == lease.Key.ApprovalDigest
}

// EncodeCNPGMigrationApprovalReceipt prepares the public signed permit for
// storage inside the private, WAL-confirmed Job delivery profile.
func EncodeCNPGMigrationApprovalReceipt(approval CNPGMigrationApproval, signature []byte) (
	workloaddelivery.JobMigrationSelection, []byte, error,
) {
	var empty workloaddelivery.JobMigrationSelection
	message, err := CNPGMigrationApprovalMessage(approval)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return empty, nil, dborderowner.ErrInvalid
	}
	digest := domainDigest(cnpgMigrationApprovalDomain, message[len(cnpgMigrationApprovalDomain)+1:])
	// Retain all signed bytes across the Job store's canonical JSON encoding,
	// including assignment and spec integers above the JSON float range.
	receipt := cnpgMigrationApprovalWire{Approval: base64.RawURLEncoding.EncodeToString(message), Signature: signature}
	raw, err := workloaddelivery.EncodePrepare(receipt)
	if err != nil || len(raw) > workloaddelivery.MaxJobMigrationApprovalBytes {
		return empty, nil, dborderowner.ErrInvalid
	}
	return workloaddelivery.JobMigrationSelection{DecisionID: approval.DecisionID, ApprovalDigest: digest}, raw, nil
}

// DecodeCNPGMigrationApprovalReceipt checks the wire and selected digest.
// PostgreSQL issue still requires the signature and independent live readback.
func DecodeCNPGMigrationApprovalReceipt(selection workloaddelivery.JobMigrationSelection, raw []byte) (CNPGMigrationApprovalReceipt, error) {
	var empty CNPGMigrationApprovalReceipt
	var wire cnpgMigrationApprovalWire
	if !selection.Valid() || len(raw) > workloaddelivery.MaxJobMigrationApprovalBytes ||
		!jwsv1.DecodeCanonical(raw, &wire) || len(wire.Signature) != ed25519.SignatureSize {
		return empty, dborderowner.ErrDenied
	}
	message, err := base64.RawURLEncoding.Strict().DecodeString(wire.Approval)
	payload, domain := bytes.CutPrefix(message, []byte(cnpgMigrationApprovalDomain+"\x00"))
	var approval CNPGMigrationApproval
	if err != nil || !domain || base64.RawURLEncoding.EncodeToString(message) != wire.Approval ||
		json.Unmarshal(payload, &approval) != nil || approval.DecisionID != selection.DecisionID {
		return empty, dborderowner.ErrDenied
	}
	reproduced, err := CNPGMigrationApprovalMessage(approval)
	if err != nil || !bytes.Equal(message, reproduced) || domainDigest(cnpgMigrationApprovalDomain, payload) != selection.ApprovalDigest {
		return empty, dborderowner.ErrDenied
	}
	return CNPGMigrationApprovalReceipt{Approval: approval, Signature: wire.Signature}, nil
}

type cnpgMigrationApprovalWire struct {
	Approval  string `json:"approval"`
	Signature []byte `json:"signature"`
}
