// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	DatabaseBindingControlRequestPath  = "/internal/iori/v1/database-binding-control-request"
	DatabaseBindingControlClaimPath    = "/internal/iori/v1/database-binding-control-claim"
	DatabaseBindingControlCompletePath = "/internal/iori/v1/database-binding-control-complete"
	DatabaseBindingControlLimit        = 16 << 10

	DatabaseBindingAuthorize  = "authorize"
	DatabaseBindingRevalidate = "revalidate"
	DatabaseBindingSignLease  = "sign-lease"

	DatabaseBindingBrokerPrincipal = "system:serviceaccount:prt-iori:iori-controller"
)

// DatabaseBindingControlRequest contains only public coordinates and proofs.
// Native tokens and the binding CA and DSN never use the directory.
type DatabaseBindingControlRequest struct {
	Version         int                          `json:"version"`
	Kind            string                       `json:"kind"`
	Nonce           string                       `json:"nonce"`
	Key             dborderowner.Key             `json:"key"`
	Generation      string                       `json:"generation"`
	WriterSessionID string                       `json:"writerSessionId"`
	StartedAt       time.Time                    `json:"startedAt"`
	Deadline        time.Time                    `json:"deadline"`
	Authorize       *DatabaseBindingGrantRequest `json:"authorize,omitempty"`
	Revalidate      *DatabaseBindingGrant        `json:"revalidate,omitempty"`
	SignLease       *DatabaseBindingLeaseRequest `json:"signLease,omitempty"`
}

func (r DatabaseBindingControlRequest) Target() (DatabaseCurrentBindingTarget, bool) {
	target, valid := r.target()
	return target, valid && r.Key == target.Order.Key && r.Generation == target.Enrollment.Generation &&
		dborderbridge.ValidNativePublicationScope(r.Key.Scope)
}

func (r DatabaseBindingControlRequest) target() (DatabaseCurrentBindingTarget, bool) {
	switch r.Kind {
	case DatabaseBindingAuthorize:
		if r.Authorize != nil && r.Revalidate == nil && r.SignLease == nil {
			return r.Authorize.Target, r.Authorize.Valid() && r.Authorize.ID == r.Nonce && currentAuditReadAt(r.Authorize.AuditRead, r.StartedAt)
		}
	case DatabaseBindingRevalidate:
		if r.Authorize == nil && r.Revalidate != nil && r.SignLease == nil {
			return r.Revalidate.Request.Target, r.Revalidate.ValidAt(r.StartedAt) && r.WriterSessionID == r.Revalidate.WriterSessionID &&
				r.Nonce != r.Revalidate.Request.ID && !r.Deadline.After(r.Revalidate.ExpiresAt)
		}
	case DatabaseBindingSignLease:
		if r.Authorize == nil && r.Revalidate == nil && r.SignLease != nil {
			return r.SignLease.target(), r.SignLease.valid() && r.SignLease.Nonce == r.Nonce
		}
	}
	return DatabaseCurrentBindingTarget{}, false
}

func (r DatabaseBindingControlRequest) Valid(now time.Time) bool {
	if r.Version != 1 || !jwsv1.ValidJTI(r.Nonce) || !jwsv1.ValidJTI(r.WriterSessionID) || r.StartedAt.IsZero() || now.Before(r.StartedAt) ||
		!now.Before(r.Deadline) || r.Deadline.Sub(r.StartedAt) > dborderowner.DatabaseProviderProbeLifetime {
		return false
	}
	_, valid := r.Target()
	return valid
}

func currentAuditReadAt(read *dbordereffect.OpenBaoCurrentAuditRead, now time.Time) bool {
	return read == nil || (!read.ReceivedAt.After(now) && now.Before(read.ReceivedAt.Add(dborderowner.DatabaseProviderProbeLifetime)))
}

func (r DatabaseBindingLeaseRequest) target() DatabaseCurrentBindingTarget {
	claim := r.Query.Claim
	return DatabaseCurrentBindingTarget{Order: claim.Request.Intent.Order, Vault: claim.Target.Vault, Binding: claim.Target.Binding,
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: r.Receipt.Generation, NamespaceID: r.Receipt.NamespaceID, MountAccessor: r.Receipt.BindingAccessor},
		ServerSPKI: r.Server}
}

func (r DatabaseBindingLeaseRequest) valid() bool {
	query, receipt := r.Query, r.Receipt
	intent := query.Claim.Request.Intent
	target := r.target()
	if !jwsv1.ValidJTI(r.Nonce) || !jwsv1.ValidJTI(query.Claim.Request.RequestID) ||
		(query.Claim.Request.CNPGAttemptID != "" && !jwsv1.ValidJTI(query.Claim.Request.CNPGAttemptID)) ||
		intent.Operation != dborderowner.CreateBinding || intent.Principal != DatabaseBindingBrokerPrincipal || !jwsv1.ValidJTI(intent.PrincipalUID) ||
		!workloaddelivery.ValidMaterialDigest(intent.ProviderPlanDigest) || !workloaddelivery.ValidMaterialDigest(intent.TargetDigest) ||
		!workloaddelivery.ValidMaterialDigest(intent.PlanDigest) || !workloaddelivery.ValidMaterialDigest(intent.BindingPayloadDigest) ||
		receipt.Version != DatabaseEnrollmentKubernetesVersion || receipt.Scope != intent.Order.Key.Scope ||
		receipt.Namespace != target.Vault.Namespace || receipt.BindingMount != target.Vault.KVMount ||
		target.ServerSPKI == ([sha256.Size]byte{}) || target.Vault.Origin != platformLoginOrigin ||
		query.Source.DeviceID != databaseBindingAuditDevice || !jwsv1.ValidJTI(query.Source.DeviceEpoch) ||
		query.Source.Vault != target.Vault || query.Source.NamespaceID != receipt.NamespaceID || query.Source.MountAccessor != receipt.BindingAccessor {
		return false
	}
	if _, err := DatabaseEnrollmentReceiptSHA256(receipt); err != nil {
		return false
	}
	_, err := ValidateDatabaseCurrentBindingTarget(target, DatabaseCurrentBindingValues)
	return err == nil
}

func (r DatabaseBindingControlRequest) SHA256() [sha256.Size]byte {
	raw, err := json.Marshal(r)
	if err != nil {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(raw)
}

type DatabaseBindingControlClaimRequest struct {
	Version        int    `json:"version"`
	InstallationID string `json:"installationId"`
	Holder         string `json:"holder"`
}

type DatabaseBindingControlClaimResponse struct {
	Request DatabaseBindingControlClaimRequest `json:"request"`
	Claim   *DatabaseBindingControlRequest     `json:"claim,omitempty"`
}

type DatabaseBindingControlCompletion struct {
	Claim  DatabaseBindingControlClaimRequest `json:"claim"`
	Nonce  string                             `json:"nonce"`
	Result DatabaseBindingControlResult       `json:"result"`
}

type DatabaseBindingControlCompletionResponse struct {
	Claim DatabaseBindingControlClaimRequest `json:"claim"`
	Nonce string                             `json:"nonce"`
}

type DatabaseBindingControlResponse struct {
	Nonce  string                        `json:"nonce"`
	Result *DatabaseBindingControlResult `json:"result,omitempty"`
}

func (r DatabaseBindingControlClaimRequest) Valid() bool {
	return r.Version == 1 && jwsv1.ValidID(r.InstallationID) && jwsv1.ValidJTI(r.Holder)
}

// The platform signs every result, including revalidation, over the exact
// immutable request digest and the time of the new readback.
type DatabaseBindingControlResult struct {
	RequestSHA256 [sha256.Size]byte          `json:"requestSha256"`
	MeasuredAt    time.Time                  `json:"measuredAt"`
	ValidUntil    time.Time                  `json:"validUntil"`
	Grant         *DatabaseBindingGrant      `json:"grant,omitempty"`
	Revalidated   bool                       `json:"revalidated,omitempty"`
	Lease         *DatabaseBindingLeaseReply `json:"lease,omitempty"`
	Denied        bool                       `json:"denied,omitempty"`
	Proof         []byte                     `json:"proof,omitempty"`
}

func (r DatabaseBindingControlResult) ProofBody() ([]byte, error) {
	r.Proof = nil
	raw, err := json.Marshal(r)
	return append([]byte("iori/database/openbao/binding-control-result/v1\x00"), raw...), err
}

func (r DatabaseBindingControlResult) ValidFor(q DatabaseBindingControlRequest, now time.Time) bool {
	if len(r.Proof) != ed25519.SignatureSize || r.RequestSHA256 == ([sha256.Size]byte{}) || r.RequestSHA256 != q.SHA256() ||
		r.MeasuredAt.Before(q.StartedAt) || now.Before(r.MeasuredAt) || !now.Before(r.ValidUntil) || r.ValidUntil.After(q.Deadline) {
		return false
	}
	if r.Denied {
		return r.Grant == nil && !r.Revalidated && r.Lease == nil
	}
	switch q.Kind {
	case DatabaseBindingAuthorize:
		return r.Grant != nil && !r.Revalidated && r.Lease == nil && r.Grant.ValidAt(now) && r.Grant.WriterSessionID == q.WriterSessionID &&
			q.Authorize != nil && SameDatabaseBindingGrantRequest(r.Grant.Request, *q.Authorize) &&
			!r.Grant.IssuedAt.Before(q.StartedAt) && !r.ValidUntil.After(r.Grant.ExpiresAt) && !r.Grant.ExpiresAt.After(q.Deadline)
	case DatabaseBindingRevalidate:
		return r.Grant == nil && r.Revalidated && r.Lease == nil && q.Revalidate != nil && !r.ValidUntil.After(q.Revalidate.ExpiresAt)
	case DatabaseBindingSignLease:
		if r.Grant != nil || r.Revalidated || r.Lease == nil || q.SignLease == nil || r.Lease.Nonce != q.Nonce {
			return false
		}
		lease := r.Lease.Lease
		names, err := dbordereffect.DatabaseEnrollmentNames(q.Key.Scope, q.Generation)
		if err != nil {
			return false
		}
		want, err := names.OrderName(q.SignLease.Query.Claim.Target.Binding.SourceID)
		return err == nil && lease.Role == want && lease.Policy == want && lease.Query == q.SignLease.Query &&
			lease.Generation == q.Generation && lease.ServerSPKISHA256 == q.SignLease.Server && len(r.Lease.Proof) == ed25519.SignatureSize &&
			!lease.IssuedAt.Before(q.StartedAt) && !now.Before(lease.IssuedAt) && !r.ValidUntil.After(lease.ValidUntil) &&
			!lease.ValidUntil.After(q.Deadline)
	}
	return false
}

func (r DatabaseBindingControlResult) Verify(q DatabaseBindingControlRequest, public ed25519.PublicKey, now time.Time) bool {
	if len(public) != ed25519.PublicKeySize || !r.ValidFor(q, now) {
		return false
	}
	body, err := r.ProofBody()
	return err == nil && ed25519.Verify(public, body, r.Proof)
}

func DecodeDatabaseBindingControl[T DatabaseBindingControlRequest | DatabaseBindingControlClaimRequest |
	DatabaseBindingControlCompletion | DatabaseBindingControlResult](raw []byte, out *T) bool {
	return len(raw) <= DatabaseBindingControlLimit && decodeBaoDatabaseControllerPacket(raw, out)
}
