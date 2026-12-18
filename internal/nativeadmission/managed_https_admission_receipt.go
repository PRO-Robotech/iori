// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	managedHTTPSAdmissionVersion    = 1
	maxManagedHTTPSAdmissionReceipt = 4096
)

type managedHTTPSCreateArming struct {
	Version            int                                     `json:"version"`
	Attempt            kubeobserve.ManagedHTTPSCreateAttempt   `json:"attempt"`
	Actor              kubeobserve.PreparedWorkloadCreateActor `json:"actor,omitzero"`
	ClosedBeforeArming bool                                    `json:"closedBeforeArming,omitempty"`
}

type managedHTTPSCreateDecision struct {
	Version                int    `json:"version"`
	ArmingDigest           string `json:"armingDigest"`
	ReviewUID              string `json:"reviewUid,omitempty"`
	CandidateUID           string `json:"candidateUid,omitempty"`
	RejectionHash          string `json:"rejectionHash,omitempty"`
	ClosedWithoutAdmission bool   `json:"closedWithoutAdmission,omitempty"`
}

func (h *ManagedHTTPSAdmission) armingPath(auditID string) string {
	return h.managedHTTPSAdmissionPath(auditID, "arming")
}

func (h *ManagedHTTPSAdmission) decisionPath(auditID string) string {
	return h.managedHTTPSAdmissionPath(auditID, "decision")
}

func (h *ManagedHTTPSAdmission) managedHTTPSAdmissionPath(auditID, kind string) string {
	identity := strings.Join([]string{h.config.InstallationID, h.config.ClusterID, auditID}, "\x00")
	return filepath.Join(h.config.StateDirectory, fmt.Sprintf("managed-https-create-%x-%s.json", sha256.Sum256([]byte(identity)), kind))
}

func (a managedHTTPSCreateArming) digest() string {
	raw, _ := json.Marshal(a)
	return managedHTTPSAdmissionHash(raw)
}

func managedHTTPSAdmissionHash(raw []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func (h *ManagedHTTPSAdmission) loadArming(ctx context.Context, auditID string) (managedHTTPSCreateArming, error) {
	armed, err := readManagedHTTPSRecord[managedHTTPSCreateArming](h.armingPath(auditID))
	if err != nil || armed.Version != managedHTTPSAdmissionVersion || armed.Attempt.AuditID != auditID || !h.validAttempt(ctx, armed.Attempt) ||
		(armed.ClosedBeforeArming && armed.Actor != (kubeobserve.PreparedWorkloadCreateActor{})) ||
		(!armed.ClosedBeforeArming && (!validManagedHTTPSWriter(armed.Actor) || armed.Actor.Username != h.config.Writer.Username || armed.Actor.UID != h.config.Writer.UID ||
			(armed.Attempt.Auditless && armed.Actor.CredentialID == ""))) {
		return managedHTTPSCreateArming{}, kubeobserve.ErrManagedHTTPSPending
	}
	return armed, nil
}

func (h *ManagedHTTPSAdmission) recordManagedHTTPSAllowed(armed managedHTTPSCreateArming, reviewUID, candidateUID string) bool {
	if !jwsv1.ValidJTI(reviewUID) || !jwsv1.ValidJTI(candidateUID) || reviewUID == candidateUID {
		return false
	}
	decision := managedHTTPSCreateDecision{Version: managedHTTPSAdmissionVersion, ArmingDigest: armed.digest(), ReviewUID: reviewUID, CandidateUID: candidateUID}
	return h.recordCreateDecision(armed.Attempt.AuditID, decision)
}

func (h *ManagedHTTPSAdmission) recordCreateDecision(auditID string, decision managedHTTPSCreateDecision) bool {
	path := h.decisionPath(auditID)
	created, err := createManagedHTTPSRecord(path, decision)
	if err != nil {
		return false
	}
	if created {
		return true
	}
	current, err := readManagedHTTPSRecord[managedHTTPSCreateDecision](path)
	return err == nil && current == decision
}

func (d managedHTTPSCreateDecision) allowed(armed managedHTTPSCreateArming) bool {
	return d.Version == managedHTTPSAdmissionVersion && d.ArmingDigest == armed.digest() && d.RejectionHash == "" && !d.ClosedWithoutAdmission &&
		jwsv1.ValidJTI(d.ReviewUID) && jwsv1.ValidJTI(d.CandidateUID) && d.ReviewUID != d.CandidateUID
}

func (d managedHTTPSCreateDecision) rejected(armed managedHTTPSCreateArming) bool {
	return d.Version == managedHTTPSAdmissionVersion && d.ArmingDigest == armed.digest() && d.ReviewUID == "" && d.CandidateUID == "" && !d.ClosedWithoutAdmission &&
		len(d.RejectionHash) == 2*sha256.Size && strings.Trim(d.RejectionHash, "0123456789abcdef") == ""
}

// ReadCreateCandidate returns the candidate from the exact, durably admitted
// attempt when independent audit is disabled. The writer must verify this UID
// and the prepared fields through a separate, live Kubernetes read.
func (h *ManagedHTTPSAdmission) ReadCreateCandidate(ctx context.Context, attempt kubeobserve.ManagedHTTPSCreateAttempt) (kubeobserve.UID, error) {
	if !h.validAttempt(ctx, attempt) || !attempt.Auditless {
		return "", kubeobserve.ErrManagedHTTPSPending
	}
	armed, err := h.loadArming(ctx, attempt.AuditID)
	if err != nil || armed.Attempt != attempt || armed.ClosedBeforeArming {
		return "", kubeobserve.ErrManagedHTTPSPending
	}
	decision, err := readManagedHTTPSRecord[managedHTTPSCreateDecision](h.decisionPath(attempt.AuditID))
	if err != nil || !decision.allowed(armed) || ctx.Err() != nil {
		return "", kubeobserve.ErrManagedHTTPSPending
	}
	return kubeobserve.UID(decision.CandidateUID), nil
}

// CloseUnadmittedCreate permanently closes an expired, conclusively
// unadmitted attempt. In audit mode, an armed attempt needs an exact terminal
// Kubernetes refusal because AdmissionReview does not carry the Audit-ID.
// With a per-request field manager, a durable closure competes with the
// admission decision for the same file and a delayed POST cannot use a new
// lease. The writer still verifies exact Kubernetes NotFound before retrying.
func (h *ManagedHTTPSAdmission) CloseUnadmittedCreate(ctx context.Context, attempt kubeobserve.ManagedHTTPSCreateAttempt) error {
	if !h.validAttempt(ctx, attempt) || h.now().Before(attempt.DispatchBefore) {
		return kubeobserve.ErrManagedHTTPSPending
	}
	neverArmed := managedHTTPSCreateArming{Version: managedHTTPSAdmissionVersion, Attempt: attempt, ClosedBeforeArming: true}
	created, err := createManagedHTTPSRecord(h.armingPath(attempt.AuditID), neverArmed)
	if err != nil || ctx.Err() != nil || h.now().Before(attempt.DispatchBefore) {
		return kubeobserve.ErrManagedHTTPSPending
	}
	if created {
		return nil
	}
	armed, err := h.loadArming(ctx, attempt.AuditID)
	if err != nil || armed.Attempt != attempt {
		return kubeobserve.ErrManagedHTTPSPending
	}
	if armed.ClosedBeforeArming {
		return nil
	}
	if attempt.Auditless {
		decision := managedHTTPSCreateDecision{Version: managedHTTPSAdmissionVersion, ArmingDigest: armed.digest(), ClosedWithoutAdmission: true}
		if h.recordCreateDecision(attempt.AuditID, decision) && ctx.Err() == nil {
			return nil
		}
		return kubeobserve.ErrManagedHTTPSPending
	}
	path := h.decisionPath(attempt.AuditID)
	decision, err := readManagedHTTPSRecord[managedHTTPSCreateDecision](path)
	if err == nil {
		if decision.rejected(armed) && ctx.Err() == nil {
			return nil
		}
		return kubeobserve.ErrManagedHTTPSPending
	}
	raw, event, err := h.readManagedHTTPSAudit(ctx, armed)
	if err != nil || !event.definitivelyRejected(attempt.AuditID) {
		return kubeobserve.ErrManagedHTTPSPending
	}
	decision = managedHTTPSCreateDecision{Version: managedHTTPSAdmissionVersion, ArmingDigest: armed.digest(), RejectionHash: managedHTTPSAdmissionHash(raw)}
	if ctx.Err() != nil || h.now().Before(attempt.DispatchBefore) {
		return kubeobserve.ErrManagedHTTPSPending
	}
	if h.recordCreateDecision(attempt.AuditID, decision) && ctx.Err() == nil {
		return nil
	}
	return kubeobserve.ErrManagedHTTPSPending
}

func createManagedHTTPSRecord[T any](path string, record T) (bool, error) {
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > maxManagedHTTPSAdmissionReceipt {
		return false, kubeobserve.ErrManagedHTTPSReceipt
	}
	err = trustedfile.CreatePrivate(path, raw)
	if errors.Is(err, trustedfile.ErrExists) {
		return false, nil
	}
	return err == nil, err
}

func readManagedHTTPSRecord[T any](path string) (T, error) {
	var result T
	raw, err := trustedfile.Read(path, maxManagedHTTPSAdmissionReceipt, true)
	if err != nil || json.Unmarshal(raw, &result) != nil {
		return result, kubeobserve.ErrManagedHTTPSReceipt
	}
	encoded, err := json.Marshal(result)
	if err != nil || !bytes.Equal(encoded, raw) {
		return result, kubeobserve.ErrManagedHTTPSReceipt
	}
	return result, nil
}
