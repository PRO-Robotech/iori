// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/validate"
	"github.com/google/uuid"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	allowedObservationSkew = 5 * time.Second
	// ObservationFreshness limits the lifetime of a controller report.
	ObservationFreshness = 120 * time.Second
)

// ValidSuspension verifies the same terminal evidence for status and wait.
func ValidSuspension(status *ioriv1.RevisionStatus) bool {
	generation, last := status.GetCurrentAssignmentGeneration(), status.GetLastObservation()
	if status.GetState() != "suspended" || status.GetResult() != "suspended" || status.GetEvaluatedAt().CheckValid() != nil ||
		status.PendingRouteRetirements == nil || status.GetRecordedOutcome() != nil || generation <= 0 || !ObservationMatches(status, last, generation) || status.GetNextAction() != "none" ||
		status.GetFreshUntil().CheckValid() != nil || status.GetPendingRouteRetirements() != 0 ||
		status.GetContradictingObservation() != nil || len(status.GetLatestServingObservations()) != 0 ||
		len(last.GetComponents()) != 1 || len(last.GetReadyComponents()) != 0 {
		return false
	}
	deadline := status.GetFreshUntil().AsTime()
	component := last.GetComponents()[0]
	return status.GetEvaluatedAt().AsTime().Before(deadline) && !deadline.After(last.GetObservedAt().AsTime().Add(ObservationFreshness)) &&
		(component.GetKind() == "worker" || component.GetKind() == "web") && component.GetState() == "suspended" &&
		validate.Name("componentId", component.GetComponentId()) == nil && specDigest.MatchString(component.GetExpectedImageDigest()) &&
		component.RequestedReplicas != nil && component.GetRequestedReplicas() == 0 &&
		component.MatchingReadyReplicas != nil && component.GetMatchingReadyReplicas() == 0 &&
		len(component.GetObservedImages()) == 0 && component.GetRoute() == nil && component.VerifiedEndpoint == nil &&
		component.RunKey == nil && component.JobCompletedAt == nil && component.PreviousJobRunKey == nil
}

// ObservationMatches ties a controller report to the requested revision and assignment.
func ObservationMatches(status *ioriv1.RevisionStatus, observation *ioriv1.UserObservation, generation int64) bool {
	requestID := observation.GetReportRequestId()
	request, err := uuid.Parse(requestID)
	components := len(observation.GetComponents())
	return observation.GetSpecRevision() == status.GetRevision() && observation.GetAssignmentGeneration() == generation &&
		ids.IsValid(observation.GetReportOperationId(), "ior") && err == nil &&
		request.String() == requestID && request.Version() == 4 && request.Variant() == uuid.RFC4122 &&
		components > 0 && components <= 32 &&
		observation.GetObservedAt().CheckValid() == nil && observation.GetReceivedAt().CheckValid() == nil &&
		!observation.GetObservedAt().AsTime().After(status.GetEvaluatedAt().AsTime().Add(allowedObservationSkew))
}
