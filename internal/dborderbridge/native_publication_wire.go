// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	NativePublicationConfirmationPath  = "/internal/iori/v1/database-publication-confirm"
	NativePublicationConfirmationLimit = 4096
)

type NativePublicationConfirmationRequest struct {
	Version    int              `json:"version"`
	Nonce      string           `json:"nonce"`
	Key        dborderowner.Key `json:"key"`
	DecisionID string           `json:"decisionId,omitempty"`
}

func (r NativePublicationConfirmationRequest) Valid() bool {
	return r.Version == 1 && jwsv1.ValidJTI(r.Nonce) && databaseidentity.ValidRequestID(r.Key.RequestID) &&
		ValidNativePublicationScope(r.Key.Scope) && (r.DecisionID == "" || jwsv1.ValidJTI(r.DecisionID))
}

func ValidNativePublicationScope(scope dborderowner.Scope) bool {
	addr := scope.Address
	return jwsv1.ValidID(scope.InstallationID) && jwsv1.ValidID(addr.AccountID) && jwsv1.ValidID(addr.ProjectID) &&
		jwsv1.ValidApplicationID(addr.ApplicationID) && jwsv1.ValidEnvironmentID(addr.EnvironmentID)
}

// NativePublicationConfirmationResponse carries the public order metadata and
// the live authorities observed by one read. WriterSessionID is a correlation
// identifier for that writer lifetime and confers no authorization.
type NativePublicationConfirmationResponse struct {
	Request         NativePublicationConfirmationRequest `json:"request"`
	WriterSessionID string                               `json:"writerSessionId"`
	Observation     NativePublicationObservation         `json:"observation"`
}

func (r NativePublicationConfirmationResponse) Valid(request NativePublicationConfirmationRequest, started, now time.Time) bool {
	return r.Request == request && jwsv1.ValidJTI(r.WriterSessionID) && r.Observation.ValidFor(request.Key, started, now) &&
		(request.DecisionID == "" || request.DecisionID == r.Observation.DecisionID)
}

func (fact NativePublicationObservation) ValidFor(key dborderowner.Key, started, now time.Time) bool {
	return fact.Publication.Key == key && jwsv1.ValidJTI(fact.DecisionID) &&
		fact.Publication.Enrollment.Valid() && jwsv1.ValidID(fact.AssignmentID) && fact.AssignmentGeneration > 0 &&
		fact.AssignmentRevision > 0 && ids.IsValid(fact.WorkloadServiceAccountID, "sva") && ids.IsValid(fact.WorkloadClientID, "soc") &&
		fact.WALGeneration > 0 && fact.ServerSPKISHA256 != ([sha256.Size]byte{}) &&
		!fact.ObservedAt.Before(started) && !fact.ObservedAt.After(now) && now.Before(fact.ValidUntil) &&
		fact.ValidUntil.Sub(fact.ObservedAt) <= dborderowner.DatabaseProviderProbeLifetime
}

// DecodeNativePublicationPacket accepts only the closed JSON representation
// emitted by the two owners, including exact names and one value per field.
func DecodeNativePublicationPacket[T NativePublicationConfirmationRequest | NativePublicationConfirmationResponse](raw []byte, into *T) bool {
	if json.Unmarshal(raw, into) != nil {
		return false
	}
	wire, err := json.Marshal(into)
	return err == nil && bytes.Equal(raw, wire)
}
