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
	Version       int    `json:"version"`
	ArmingDigest  string `json:"armingDigest"`
	ReviewUID     string `json:"reviewUid,omitempty"`
	CandidateUID  string `json:"candidateUid,omitempty"`
	RejectionHash string `json:"rejectionHash,omitempty"`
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
		(!armed.ClosedBeforeArming && (!validManagedHTTPSWriter(armed.Actor) || armed.Actor.Username != h.config.Writer.Username || armed.Actor.UID != h.config.Writer.UID)) {
		return managedHTTPSCreateArming{}, kubeobserve.ErrManagedHTTPSPending
	}
	return armed, nil
}

func (h *ManagedHTTPSAdmission) recordManagedHTTPSAllowed(armed managedHTTPSCreateArming, reviewUID, candidateUID string) bool {
	if !jwsv1.ValidJTI(reviewUID) || !jwsv1.ValidJTI(candidateUID) || reviewUID == candidateUID {
		return false
	}
	decision := managedHTTPSCreateDecision{Version: managedHTTPSAdmissionVersion, ArmingDigest: armed.digest(), ReviewUID: reviewUID, CandidateUID: candidateUID}
	path := h.decisionPath(armed.Attempt.AuditID)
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
	return d.Version == managedHTTPSAdmissionVersion && d.ArmingDigest == armed.digest() && d.RejectionHash == "" &&
		jwsv1.ValidJTI(d.ReviewUID) && jwsv1.ValidJTI(d.CandidateUID) && d.ReviewUID != d.CandidateUID
}

func (d managedHTTPSCreateDecision) rejected(armed managedHTTPSCreateArming) bool {
	return d.Version == managedHTTPSAdmissionVersion && d.ArmingDigest == armed.digest() && d.ReviewUID == "" && d.CandidateUID == "" &&
		len(d.RejectionHash) == 2*sha256.Size && strings.Trim(d.RejectionHash, "0123456789abcdef") == ""
}

// CloseUnadmittedCreate permanently closes an expired, conclusively
// unadmitted attempt. AdmissionReview does not carry the parent's Audit-ID.
// A dispatched attempt therefore needs an exact terminal Kubernetes refusal
// before the writer may open a new lease with the same request body.
// The writer still verifies exact Kubernetes NotFound after this succeeds.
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
	created, err = createManagedHTTPSRecord(path, decision)
	if err != nil || ctx.Err() != nil {
		return kubeobserve.ErrManagedHTTPSPending
	}
	if created {
		return nil
	}
	current, err := readManagedHTTPSRecord[managedHTTPSCreateDecision](path)
	if err != nil || current != decision || ctx.Err() != nil {
		return kubeobserve.ErrManagedHTTPSPending
	}
	return nil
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
