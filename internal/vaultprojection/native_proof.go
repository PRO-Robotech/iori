// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
)

// maxProofPathBytes matches the longest accepted workload delivery reference.
const maxProofPathBytes = 2048

// ProofCheck carries the opening WAL-confirmed head and the exact ACL rules
// required by the current authorization. ClientID is selected from the
// installation's enrolled SOCs for workload subjects and is empty for humans.
type ProofCheck struct {
	Key      ProjectionKey           `json:"key"`
	ClientID string                  `json:"clientId"`
	Required []vaultgrant.ACLProfile `json:"required"`
	Before   Revision                `json:"before"`
}

// Valid checks the bounded request before any installed-profile or ACL read.
// The claimed enrollment and mounted rule scope also require configuration.
func (q ProofCheck) Valid() bool {
	if !q.Key.Valid() || q.Before.Number <= 0 || !journalDigestPattern.MatchString(q.Before.Digest) ||
		len(q.Required) > maxWorkloadPolicyBindings {
		return false
	}
	if q.ClientID == "" {
		if OpenBaoHumanPolicyName(q.Key.InstallationID, q.Key.SubjectID) == "" {
			return false
		}
	} else if !validWorkloadClient(q.Key.SubjectID, q.ClientID) {
		return false
	}
	for _, rule := range q.Required {
		if (rule.Capability != "read" && (q.ClientID != "" || rule.Capability != "create")) ||
			len(rule.Path) > maxProofPathBytes {
			return false
		}
		for segment := range strings.SplitSeq(rule.Path, "/") {
			if !jwsv1.ValidID(segment) {
				return false
			}
		}
	}
	return true
}

// ProofVerdict is the result of observing the installed policy at the opening
// journal digest. A missing capability is distinguished from any policy drift.
type ProofVerdict string

const (
	ProofMatched           ProofVerdict = "matched"
	ProofNotReady          ProofVerdict = "not_ready"
	ProofMissingCapability ProofVerdict = "missing_capability"
)

// NewControllerReader keeps WAL and authorization checks in the caller and
// requests native ACL verification from its installed controller.
func NewControllerReader(config Config, journal AppliedJournal, observe func(context.Context, ProofCheck) (ProofVerdict, error)) (*Reader, error) {
	if journal == nil || observe == nil || !validProjectionConfig(config) {
		return nil, ErrProjectionUnavailable
	}
	return &Reader{config: cloneProjectionConfig(config), journal: journal, observeACL: observe}, nil
}

func (r *Reader) acceptsProofCheck(ctx context.Context, q ProofCheck) bool {
	if !r.accepts(ctx, q.Key) || !q.Valid() || q.ClientID != r.config.WorkloadClients[q.Key.SubjectID] ||
		(q.ClientID == "" && !r.config.HumanPolicies) {
		return false
	}
	for _, rule := range q.Required {
		if !validProjectionRule(r.config.Endpoint.KVMount, r.config.DatabaseMounts, rule) ||
			(q.ClientID != "" && !workloadReadRule(r.config.Endpoint.KVMount, rule)) {
			return false
		}
	}
	return true
}

func (r *Reader) verifyControllerACL(ctx context.Context, q ProofCheck) error {
	if !r.acceptsProofCheck(ctx, q) {
		if q.Before.Number <= 0 {
			guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLHeadNotApplied)
		}
		return fmt.Errorf("step=verify_native: %w", ErrProjectionUnavailable)
	}
	q.Required = slices.Clone(q.Required)
	verdict, err := r.observeACL(ctx, q)
	if ctx.Err() != nil {
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLRequestEnded)
		return ErrProjectionUnavailable
	}
	if err != nil {
		return fmt.Errorf("step=verify_native: %w", ErrProjectionUnavailable)
	}
	switch verdict {
	case ProofMatched:
		return nil
	case ProofNotReady:
		return ErrProjectionNotReady
	case ProofMissingCapability:
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLCapabilityMissing)
		return errRequiredACLCapabilityMissing
	default:
		return fmt.Errorf("step=verify_native: %w", ErrProjectionUnavailable)
	}
}

// CheckNativeProof applies the same installed identity, native ACL and digest
// checks as local read-back. Config comes from the controller's installation
// and enrollment read, independently of the submitted request.
func CheckNativeProof(ctx context.Context, config Config, native NativeReader, q ProofCheck) (ProofVerdict, error) {
	r := Reader{config: config, native: native}
	if native == nil || !r.acceptsProofCheck(ctx, q) || !validProjectionConfig(config) {
		return "", ErrProjectionUnavailable
	}
	err := r.verifyLocalACL(ctx, q.Key, q.Required, q.Before)
	if ctx.Err() != nil {
		guardtiming.RecordOwnerACLReason(ctx, guardtiming.OwnerACLRequestEnded)
		return "", ErrProjectionUnavailable
	}
	switch {
	case err == nil:
		return ProofMatched, nil
	case err == errRequiredACLCapabilityMissing:
		return ProofMissingCapability, nil
	case errors.Is(err, ErrProjectionNotReady):
		return ProofNotReady, nil
	default:
		return "", err
	}
}
