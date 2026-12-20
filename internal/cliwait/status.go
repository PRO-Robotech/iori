// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliwait

import (
	"maps"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/validate"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	allowedObservationSkew = 5 * time.Second
	observationFreshness   = 120 * time.Second
)

var (
	canonicalKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	imageDigest  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func validProjection(status *ioriv1.RevisionStatus, environmentID string, pinned int64, address *ioriv1.EnvironmentAddress) bool {
	if status == nil || !completeAddress(status.GetAddress(), environmentID) ||
		(address != nil && !proto.Equal(status.GetAddress(), address)) ||
		status.Revision == nil || status.DesiredRevision == nil || status.GetEvaluatedAt().CheckValid() != nil ||
		status.PendingRouteRetirements == nil || status.GetPendingRouteRetirements() < 0 || status.GetPendingRouteRetirements() > 128 ||
		!knownNextAction(status.GetNextAction()) {
		return false
	}
	revision, desired, state, result := status.GetRevision(), status.GetDesiredRevision(), status.GetState(), status.GetResult()
	if pinned != 0 && revision != pinned || pinned == 0 && revision != desired {
		return false
	}
	if state == "spec_absent" {
		return revision == 0 && desired == 0 && result == "wait" && len(status.GetDiagnostics()) == 0 &&
			status.GetPendingRouteRetirements() == 0 && status.GetRecordedOutcome() == nil &&
			status.GetLastObservation() == nil && status.GetLastVerified() == nil && status.GetContradictingObservation() == nil &&
			len(status.GetLatestServingObservations()) == 0 && status.GetFreshUntil() == nil &&
			status.GetFirstObservationStartedAt() == nil && status.GetFirstObservationDueAt() == nil
	}
	if revision <= 0 || desired < revision || (desired > revision) != (state == "superseded") ||
		(result == "attempt_failed") != (status.GetRecordedOutcome() != nil) {
		return false
	}
	switch state {
	case "unassigned", "handoff", "fence_plan_changed", "waiting_first_report", "first_report_overdue", "reconciling", "partial":
		return result == "wait"
	case "superseded":
		return result == "superseded"
	case "stale":
		return result == "wait" || result == "attempt_failed" && validFailure(status)
	case "needs_intervention":
		return result == "attempt_failed" && validFailure(status)
	case "ready":
		return result == "ready" && validReady(status)
	case "suspended":
		return result == "suspended" && validSuspended(status)
	default:
		return false
	}
}

func validSuspended(status *ioriv1.RevisionStatus) bool {
	generation, last := status.GetCurrentAssignmentGeneration(), status.GetLastObservation()
	if generation <= 0 || !observationMatches(status, last, generation) || status.GetNextAction() != "none" ||
		status.GetFreshUntil().CheckValid() != nil || status.GetPendingRouteRetirements() != 0 ||
		status.GetContradictingObservation() != nil || len(status.GetLatestServingObservations()) != 0 ||
		len(last.GetComponents()) != 1 || len(last.GetReadyComponents()) != 0 {
		return false
	}
	deadline := status.GetFreshUntil().AsTime()
	component := last.GetComponents()[0]
	return status.GetEvaluatedAt().AsTime().Before(deadline) && !deadline.After(last.GetObservedAt().AsTime().Add(observationFreshness)) &&
		(component.GetKind() == "worker" || component.GetKind() == "web") && component.GetState() == "suspended" &&
		validate.Name("componentId", component.GetComponentId()) == nil && imageDigest.MatchString(component.GetExpectedImageDigest()) &&
		component.RequestedReplicas != nil && component.GetRequestedReplicas() == 0 &&
		component.MatchingReadyReplicas != nil && component.GetMatchingReadyReplicas() == 0 &&
		len(component.GetObservedImages()) == 0 && component.GetRoute() == nil && component.VerifiedEndpoint == nil
}

func terminalStatus(status *ioriv1.RevisionStatus) error {
	if status.GetState() == "spec_absent" {
		return ErrSpecAbsent
	}
	switch status.GetResult() {
	case "attempt_failed":
		return ErrAttemptFailed
	case "superseded":
		return ErrSuperseded
	default:
		return nil
	}
}

func validReady(status *ioriv1.RevisionStatus) bool {
	generation := status.GetCurrentAssignmentGeneration()
	last, verified := status.GetLastObservation(), status.GetLastVerified()
	if generation <= 0 || status.GetFreshUntil().CheckValid() != nil || status.GetPendingRouteRetirements() != 0 ||
		!observationMatches(status, last, generation) || !observationMatches(status, verified, generation) {
		return false
	}
	proofDeadline := verified.GetObservedAt().AsTime().Add(observationFreshness)
	if !status.GetEvaluatedAt().AsTime().Before(proofDeadline) || status.GetFreshUntil().AsTime().After(proofDeadline) {
		return false
	}
	if contradiction := status.GetContradictingObservation(); contradiction != nil {
		if contradiction.GetObservedAt().CheckValid() != nil ||
			contradiction.GetAssignmentGeneration() == generation &&
				!contradiction.GetObservedAt().AsTime().Before(verified.GetObservedAt().AsTime()) {
			return false
		}
	}
	currentComponents := readyComponents(last, status.GetRevision())
	verifiedComponents := readyComponents(verified, status.GetRevision())
	return currentComponents != nil && maps.Equal(currentComponents, verifiedComponents)
}

type componentIdentity struct {
	kind, digest, runKey string
	jobCompletedAt       time.Time
}

func readyComponents(observation *ioriv1.UserObservation, revision int64) map[string]componentIdentity {
	if len(observation.GetReadyComponents()) != len(observation.GetComponents()) {
		return nil
	}
	remaining := make(map[string]struct{}, len(observation.GetReadyComponents()))
	for _, id := range observation.GetReadyComponents() {
		if _, duplicate := remaining[id]; duplicate || validate.Name("componentId", id) != nil {
			return nil
		}
		remaining[id] = struct{}{}
	}
	components := make(map[string]componentIdentity, len(remaining))
	observedAt := observation.GetObservedAt().AsTime()
	for _, component := range observation.GetComponents() {
		id := component.GetComponentId()
		if _, ready := remaining[id]; !ready || !componentReady(component, revision, observedAt) {
			return nil
		}
		delete(remaining, id)
		identity := componentIdentity{kind: component.GetKind(), digest: component.GetExpectedImageDigest(), runKey: component.GetRunKey()}
		if identity.kind == "job" {
			identity.jobCompletedAt = component.GetJobCompletedAt().AsTime()
		}
		components[id] = identity
	}
	return components
}

func componentReady(component *ioriv1.ComponentStatus, revision int64, observedAt time.Time) bool {
	if !imagesConfirmDigest(component) {
		return false
	}
	switch component.GetKind() {
	case "web", "worker":
		if component.GetState() != "ready" {
			return false
		}
		requested := component.GetRequestedReplicas()
		matching := component.GetMatchingReadyReplicas()
		if (component.RequestedReplicas != nil && (requested < 1 || requested > 50)) ||
			(component.MatchingReadyReplicas != nil && (matching < max(1, requested) || matching > 50)) {
			return false
		}
	case "job":
		completedAt := component.GetJobCompletedAt()
		if component.GetState() != "succeeded" || !canonicalKey.MatchString(component.GetRunKey()) ||
			completedAt.CheckValid() != nil || completedAt.GetNanos()%1_000_000 != 0 || completedAt.AsTime().After(observedAt) ||
			(component.PreviousJobRunKey != nil && !canonicalKey.MatchString(component.GetPreviousJobRunKey())) {
			return false
		}
	default:
		return false
	}
	route := component.GetRoute()
	if route == nil {
		return component.VerifiedEndpoint == nil
	}
	revisions := route.GetServingRevisions()
	return component.GetKind() == "web" && route.GetState() == "current" && len(revisions) == 1 && revisions[0] == revision &&
		validVerifiedEndpoint(component.GetVerifiedEndpoint())
}

func imagesConfirmDigest(component *ioriv1.ComponentStatus) bool {
	expected := component.GetExpectedImageDigest()
	images := component.GetObservedImages()
	if !imageDigest.MatchString(expected) || len(images) == 0 || len(images) > 150 {
		return false
	}
	seen := make(map[[2]string]struct{}, len(images))
	var matched bool
	for _, image := range images {
		pair := [2]string{image.GetImageDigest(), image.GetRuntimeImageDigest()}
		if _, duplicate := seen[pair]; duplicate || !imageDigest.MatchString(pair[0]) || !imageDigest.MatchString(pair[1]) {
			return false
		}
		seen[pair] = struct{}{}
		matched = matched || pair[0] == expected
	}
	return matched
}

func validVerifiedEndpoint(raw string) bool {
	if len(raw) > 512 || !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, " \t\r\n?#\\") {
		return false
	}
	endpoint, err := url.Parse(raw)
	if err != nil || endpoint.User != nil || endpoint.Hostname() == "" || strings.HasSuffix(endpoint.Host, ":") {
		return false
	}
	if port := endpoint.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		return err == nil && number != 0
	}
	return true
}

func validFailure(status *ioriv1.RevisionStatus) bool {
	outcome, last := status.GetRecordedOutcome(), status.GetLastObservation()
	generation := outcome.GetAssignmentGeneration()
	return outcome.GetResult() == "attempt_failed" && generation > 0 &&
		(status.CurrentAssignmentGeneration == nil || status.GetCurrentAssignmentGeneration() == generation) &&
		observationMatches(status, last, generation) &&
		outcome.GetReportOperationId() == last.GetReportOperationId() &&
		proto.Equal(outcome.GetObservedAt(), last.GetObservedAt())
}

func observationMatches(status *ioriv1.RevisionStatus, observation *ioriv1.UserObservation, generation int64) bool {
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

func knownNextAction(action string) bool {
	switch action {
	case "wait", "contact_platform_operator", "fix_spec", "contact_dependency_owner", "inspect_desired_revision", "none":
		return true
	default:
		return false
	}
}

func completeAddress(address *ioriv1.EnvironmentAddress, environmentID string) bool {
	return address.GetEnvironmentId() == environmentID && canonicalKey.MatchString(address.GetAccountId()) && canonicalKey.MatchString(address.GetProjectId()) &&
		hyphenID(address.GetApplicationId(), "iap")
}

func hyphenID(id, prefix string) bool {
	body, ok := strings.CutPrefix(id, prefix+"-")
	return ok && ids.IsValid(prefix+body, prefix)
}
