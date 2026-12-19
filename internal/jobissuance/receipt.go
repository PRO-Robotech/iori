// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package jobissuance records the delivery owner's completed guarded reads for
// an authenticated protected Job Prepare attempt.
package jobissuance

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

var (
	ErrUnavailable = errors.New("protected Job issuance receipt unavailable")
	ErrConflict    = errors.New("protected Job issuance attempt conflicts")
)

// Slot pins the receipt writer to the independently installed Job delivery slot.
type Slot struct {
	InstallationID string `json:"installation_id"`
	AccountID      string `json:"account_id"`
	ProjectID      string `json:"project_id"`
	ApplicationID  string `json:"application_id"`
	EnvironmentID  string `json:"environment_id"`
	ComponentID    string `json:"component_id"`
}

func (s Slot) valid() bool {
	return jwsv1.ValidID(s.InstallationID) && jwsv1.ValidID(s.AccountID) && jwsv1.ValidID(s.ProjectID) &&
		jwsv1.ValidApplicationID(s.ApplicationID) && jwsv1.ValidEnvironmentID(s.EnvironmentID) &&
		jwsv1.ValidID(s.ComponentID)
}

type podIdentity struct {
	Name              string `json:"name"`
	UID               string `json:"uid"`
	AuditID           string `json:"audit_id"`
	NamespaceUID      string `json:"namespace_uid"`
	ServiceAccountUID string `json:"service_account_uid"`
}

type assignmentPair struct {
	Generation    string `json:"generation"`
	Revision      string `json:"revision"`
	TargetsDigest string `json:"targets_digest"`
}

type bindingProjection struct {
	FileName      string `json:"file_name"`
	Kind          string `json:"kind"`
	Version       string `json:"version"`
	LocatorDigest string `json:"locator_digest"`
}

type issuanceMetadata struct {
	Version                 int                         `json:"version"`
	AttemptID               string                      `json:"attempt_id"`
	Slot                    Slot                        `json:"slot"`
	ClusterID               string                      `json:"cluster_id"`
	ProfileID               string                      `json:"profile_id"`
	ProfileDigest           string                      `json:"profile_digest"`
	LaunchPlanDigest        string                      `json:"launch_plan_digest"`
	MaterialDigest          string                      `json:"material_digest"`
	Pod                     podIdentity                 `json:"pod"`
	Job                     workloadgrant.JobProvenance `json:"job"`
	Pair                    assignmentPair              `json:"pair"`
	FenceInventoryDigest    string                      `json:"fence_inventory_digest"`
	ACLDigest               string                      `json:"acl_digest"`
	AppliedProjectionDigest string                      `json:"applied_projection_digest"`
	AppliedProjectionRev    string                      `json:"applied_projection_revision"`
	Bindings                []bindingProjection         `json:"bindings"`
}

// Attempt is a canonical, redacted snapshot of the issuance coordinates. Its
// constructor accepts approval and binding metadata independently of values.
type Attempt struct {
	slot      Slot
	attemptID string
	runKey    string
	jobUID    string
	podUID    string
	canonical string
	digest    string
}

// CanonicalMetadata is the versioned JSON stored with the receipt.
func (a Attempt) CanonicalMetadata() string { return a.canonical }

func (a Attempt) Digest() string { return a.digest }

// Receipt identifies an immutable committed statement. RecordedAt is the
// original database recording time, including on exact retries.
type Receipt struct {
	Digest     string
	RecordedAt time.Time
}

func (r Receipt) Matches(a Attempt) bool {
	return r.Digest == a.digest && workloaddelivery.ValidMaterialDigest(r.Digest) &&
		r.RecordedAt.Year() >= 1970 && r.RecordedAt.Year() < 10000
}

// Recorder must confirm the persisted receipt using the installed durability
// authority before returning it. The input and result contain no values.
type Recorder interface {
	Record(context.Context, Attempt) (Receipt, error)
}

// NewAttempt prepares the immutable metadata for the batch the owner selected.
// Callers record it only after every read for that batch succeeds.
func NewAttempt(attemptID, targetID string, approval workloadgrant.Approval, bindings []workloaddelivery.Binding) (Attempt, error) {
	scope, query, job := approval.Scope, approval.Query, approval.Job
	slot := Slot{InstallationID: scope.InstallationID, AccountID: scope.AccountID, ProjectID: scope.ProjectID,
		ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID, ComponentID: scope.ComponentID}
	if !jwsv1.ValidJTI(attemptID) || !jwsv1.ValidID(targetID) || !slot.valid() || !scope.Valid() ||
		!approval.MatchesJob(targetID) || approval.FenceTargetID != targetID ||
		!jwsv1.ValidJTI(job.UID) || !jwsv1.ValidJTI(query.PodUID) || !jwsv1.ValidJTI(approval.AuditID) ||
		!workloaddelivery.ValidConfigMapName(query.PodName) || query.ProfileID != scope.ProfileID ||
		query.LaunchPlanDigest != scope.LaunchPlanDigest || !workloaddelivery.ValidMaterialDigest(query.MaterialDigest) ||
		!workloaddelivery.ValidMaterialDigest(approval.ProtectedTargetsDigest) ||
		!workloaddelivery.ValidMaterialDigest(approval.FenceInventoryDigest) ||
		!workloaddelivery.ValidMaterialDigest(approval.ACLDigest) || !approval.Projection.Valid() {
		return Attempt{}, ErrUnavailable
	}
	projection, err := projectBindings(scope.VaultNamespace, bindings)
	if err != nil {
		return Attempt{}, err
	}
	record := issuanceMetadata{Version: 1, AttemptID: attemptID, Slot: slot, ClusterID: scope.ClusterID, ProfileID: scope.ProfileID,
		ProfileDigest: scope.ProfileDigest, LaunchPlanDigest: scope.LaunchPlanDigest, MaterialDigest: query.MaterialDigest,
		Pod: podIdentity{Name: query.PodName, UID: query.PodUID, AuditID: approval.AuditID,
			NamespaceUID: scope.NamespaceUID, ServiceAccountUID: scope.ServiceAccountUID},
		Job: job, Pair: assignmentPair{Generation: scope.AssignmentGeneration, Revision: scope.Revision,
			TargetsDigest: approval.ProtectedTargetsDigest},
		FenceInventoryDigest: approval.FenceInventoryDigest, ACLDigest: approval.ACLDigest,
		AppliedProjectionDigest: approval.Projection.Digest, AppliedProjectionRev: approval.Projection.Revision,
		Bindings: projection}
	canonical, err := workloaddelivery.EncodePrepare(record)
	if err != nil {
		return Attempt{}, ErrUnavailable
	}
	return Attempt{slot: slot, attemptID: attemptID, runKey: job.RunKey, jobUID: job.UID, podUID: query.PodUID,
		canonical: string(canonical), digest: digest("iori-job-issuance-receipt-v1", canonical)}, nil
}

func projectBindings(vaultNamespace string, bindings []workloaddelivery.Binding) ([]bindingProjection, error) {
	if bindings == nil || len(bindings) > 32 {
		return nil, ErrUnavailable
	}
	projection := make([]bindingProjection, len(bindings))
	for i, binding := range bindings {
		if !workloaddelivery.ValidBinding(binding) {
			return nil, ErrUnavailable
		}
		// Hash an ordered JSON tuple so each locator field has an exact boundary.
		coordinates := []string{vaultNamespace, binding.Path, binding.Key}
		if binding.Kind == "database" {
			coordinates = append(coordinates, binding.DatabaseBindingDigest)
		}
		locator, err := workloaddelivery.EncodePrepare(coordinates)
		if err != nil {
			return nil, ErrUnavailable
		}
		projection[i] = bindingProjection{FileName: binding.FileName, Kind: binding.Kind,
			Version: binding.Version, LocatorDigest: digest("iori-job-issuance-vault-locator-v1", locator)}
	}
	slices.SortFunc(projection, func(first, second bindingProjection) int {
		return strings.Compare(first.FileName, second.FileName)
	})
	for i := 1; i < len(projection); i++ {
		if projection[i-1].FileName == projection[i].FileName {
			return nil, ErrUnavailable
		}
	}
	return projection, nil
}

func digest(domain string, canonical []byte) string {
	sum := sha256.New()
	_, _ = sum.Write([]byte(domain + "\x00"))
	_, _ = sum.Write(canonical)
	return fmt.Sprintf("sha256:%x", sum.Sum(nil))
}
