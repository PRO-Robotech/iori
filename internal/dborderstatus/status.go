// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package dborderstatus defines the credential-free public database status.
package dborderstatus

import "time"

const (
	Unknown = "Unknown"
	Pending = "Pending"
	Failed  = "Failed"
	Ready   = "Ready"

	OwnerStatusNotConfigured = "OwnerStatusNotConfigured"
	OwnerStatusUnavailable   = "OwnerStatusUnavailable"
	OwnerObservationStale    = "OwnerObservationStale"
	OwnerEvidenceInvalid     = "OwnerEvidenceInvalid"
	AssignmentUnavailable    = "AssignmentUnavailable"
	WaitingForResources      = "WaitingForResources"
	WaitingForBinding        = "WaitingForBinding"
	WaitingForPostgreSQL     = "WaitingForPostgreSQL"
	ProvisioningFailed       = "ProvisioningFailed"
	PostgreSQLReady          = "PostgreSQLReady"

	MaxFreshness = 30 * time.Second
)

type Status struct {
	EnvironmentID string     `json:"environmentId"`
	RequestID     string     `json:"requestId"`
	SourceID      string     `json:"sourceId"`
	Class         string     `json:"class"`
	Revision      int64      `json:"revision,string"`
	Phase         string     `json:"phase"`
	Reason        string     `json:"reason"`
	NextAction    string     `json:"nextAction"`
	EvaluatedAt   time.Time  `json:"evaluatedAt"`
	ObservedAt    *time.Time `json:"observedAt,omitempty"`
	FreshUntil    *time.Time `json:"freshUntil,omitempty"`
}

// Condition maps the only public reason codes to their phase and next action.
func Condition(reason string) (phase, nextAction string) {
	switch reason {
	case OwnerStatusNotConfigured, OwnerEvidenceInvalid:
		return Unknown, "ContactOperator"
	case OwnerStatusUnavailable, OwnerObservationStale:
		return Unknown, "RetryStatus"
	case AssignmentUnavailable:
		return Unknown, "CheckAssignment"
	case WaitingForResources, WaitingForBinding, WaitingForPostgreSQL:
		return Pending, "Wait"
	case ProvisioningFailed:
		return Failed, "ContactOperator"
	case PostgreSQLReady:
		return Ready, "VerifyApplicationAccess"
	default:
		return "", ""
	}
}

func FreshWindow(observedAt, evaluatedAt, freshUntil time.Time) bool {
	return !observedAt.IsZero() && !evaluatedAt.Before(observedAt) &&
		evaluatedAt.Before(freshUntil) && freshUntil.Sub(observedAt) <= MaxFreshness
}
