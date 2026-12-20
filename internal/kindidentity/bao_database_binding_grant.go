// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type DatabaseBindingGrantRequest struct {
	ID            string                                 `json:"id"`
	ObservationID string                                 `json:"observationId"`
	ActorUID      string                                 `json:"actorUid"`
	Receipt       DatabaseEnrollmentReceipt              `json:"receipt"`
	Target        DatabaseCurrentBindingTarget           `json:"target"`
	Purpose       DatabaseCurrentBindingPurpose          `json:"purpose"`
	Probe         dbordereffect.OpenBaoCurrentProbe      `json:"probe,omitzero"`
	AuditRead     *dbordereffect.OpenBaoCurrentAuditRead `json:"auditRead,omitempty"`
}

func (r DatabaseBindingGrantRequest) Valid() bool {
	target, receipt := r.Target, r.Receipt
	if !jwsv1.ValidJTI(r.ID) || !jwsv1.ValidJTI(r.ObservationID) || !jwsv1.ValidJTI(r.ActorUID) ||
		receipt.Version != DatabaseEnrollmentKubernetesVersion ||
		receipt.Generation != target.Enrollment.Generation || receipt.Scope != target.Order.Key.Scope ||
		receipt.Namespace != target.Vault.Namespace || receipt.NamespaceID != target.Enrollment.NamespaceID ||
		receipt.BindingMount != target.Vault.KVMount || receipt.BindingAccessor != target.Enrollment.MountAccessor ||
		target.ServerSPKI == ([sha256.Size]byte{}) || target.Vault.Origin != platformLoginOrigin {
		return false
	}
	if _, err := DatabaseEnrollmentReceiptSHA256(receipt); err != nil {
		return false
	}
	if _, err := ValidateDatabaseCurrentBindingTarget(target, r.Purpose); err != nil {
		return false
	}
	switch r.Purpose {
	case DatabaseCurrentBindingValues:
		return r.AuditRead == nil && r.Probe == dbordereffect.OpenBaoVersionOne
	case DatabaseCurrentBindingMetadata:
		return r.AuditRead == nil && (r.Probe == dbordereffect.OpenBaoMetadataBefore || r.Probe == dbordereffect.OpenBaoMetadataAfter)
	default:
		return r.Purpose == DatabaseCurrentBindingAudit && r.Probe == "" && r.AuditRead != nil && r.AuditRead.Valid()
	}
}

type DatabaseBindingGrant struct {
	Request          DatabaseBindingGrantRequest `json:"request"`
	WriterSessionID  string                      `json:"writerSessionId"`
	AssignmentSHA256 [sha256.Size]byte           `json:"assignmentSha256"`
	IssuedAt         time.Time                   `json:"issuedAt"`
	ExpiresAt        time.Time                   `json:"expiresAt"`
	Proof            []byte                      `json:"proof,omitzero"`
}

func (g DatabaseBindingGrant) ProofBody() ([]byte, error) {
	g.Proof = nil
	raw, err := json.Marshal(g)
	return append([]byte("iori/database/openbao/current-binding-grant/v2\x00"), raw...), err
}

func (g DatabaseBindingGrant) ValidAt(now time.Time) bool {
	if read := g.Request.AuditRead; read != nil &&
		(g.IssuedAt.Before(read.ReceivedAt) || g.ExpiresAt.After(read.ReceivedAt.Add(dborderowner.DatabaseProviderProbeLifetime))) {
		return false
	}
	return len(g.Proof) == ed25519.SignatureSize && g.Request.Valid() &&
		jwsv1.ValidJTI(g.WriterSessionID) && g.AssignmentSHA256 != ([sha256.Size]byte{}) &&
		!g.IssuedAt.IsZero() && !now.Before(g.IssuedAt) && now.Before(g.ExpiresAt) &&
		g.ExpiresAt.Sub(g.IssuedAt) <= dborderowner.DatabaseProviderProbeLifetime
}

func (g DatabaseBindingGrant) Verify(public ed25519.PublicKey, now time.Time) bool {
	if len(public) != ed25519.PublicKeySize || !g.ValidAt(now) {
		return false
	}
	body, err := g.ProofBody()
	return err == nil && ed25519.Verify(public, body, g.Proof)
}

func SameDatabaseBindingGrantRequest(first, second DatabaseBindingGrantRequest) bool {
	firstDigest, firstErr := DatabaseEnrollmentReceiptSHA256(first.Receipt)
	secondDigest, secondErr := DatabaseEnrollmentReceiptSHA256(second.Receipt)
	return firstErr == nil && secondErr == nil && firstDigest == secondDigest &&
		first.ID == second.ID && first.ObservationID == second.ObservationID && first.ActorUID == second.ActorUID && first.Target == second.Target &&
		first.Purpose == second.Purpose && first.Probe == second.Probe &&
		((first.AuditRead == nil && second.AuditRead == nil) || (first.AuditRead != nil && second.AuditRead != nil && *first.AuditRead == *second.AuditRead))
}

type DatabaseBindingLeaseRequest struct {
	Nonce   string                                    `json:"nonce"`
	Receipt DatabaseEnrollmentReceipt                 `json:"receipt"`
	Server  [sha256.Size]byte                         `json:"serverSpkiSha256"`
	Query   dbordereffect.OpenBaoBindingIssuanceQuery `json:"query"`
}

type DatabaseBindingLeaseReply struct {
	Nonce string                                      `json:"nonce"`
	Lease dbordereffect.OpenBaoBindingEnrollmentLease `json:"lease"`
	Proof []byte                                      `json:"proof"`
}
