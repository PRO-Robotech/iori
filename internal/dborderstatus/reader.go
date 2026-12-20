// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderstatus

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
)

// Basis binds an owner read to the current declaration and assignment. Its
// coordinates are private and must be verified by the owner before probing.
type Basis struct {
	InstallationID string
	Address        struct{ AccountID, ProjectID, ApplicationID, EnvironmentID string }

	RequestID, SourceID, Class, SpecDigest, ControllerSubjectID, ProtectedTargetsDigest string
	Revision, AssignmentGeneration                                                      int64
}

// Observation comes from the installed trusted reader. The reader verifies
// the durable record of the original signed admission. SQLReachable requires
// live SQL against the exact published order under this basis. FreshUntil
// bounds all of the live authority used to obtain the observation.
type Observation struct {
	Basis                                            Basis
	AdmissionDecisionID, AdmissionSpecDigest         string
	AdmissionRevision, AdmissionAssignmentGeneration int64
	Reason                                           string
	ObservedAt, FreshUntil                           time.Time
	SQLReachable                                     bool
	CNPGMetrics                                      *contract.Ownership `json:"cnpgMetrics,omitempty"`
	CNPGLogs                                         *contract.Ownership `json:"cnpgLogs,omitempty"`
}

type Reader func(context.Context, Basis) (Observation, error)
