// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderstatus

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	OwnerStatusPath    = "/internal/iori/v1/database-order-status"
	OwnerStatusVersion = 1
	OwnerStatusLimit   = 4 << 10
)

var basisDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type OwnerStatusRequest struct {
	Version            int    `json:"version"`
	Nonce              string `json:"nonce"`
	Basis              Basis  `json:"basis"`
	IncludeCNPGMetrics bool   `json:"includeCnpgMetrics,omitempty"`
	IncludeCNPGLogs    bool   `json:"includeCnpgLogs,omitempty"`
}

type OwnerStatusReply struct {
	Request     OwnerStatusRequest `json:"request"`
	EvaluatedAt time.Time          `json:"evaluatedAt"`
	Observation Observation        `json:"observation"`
}

func (r OwnerStatusRequest) Valid(installation string) bool {
	b := r.Basis
	a := b.Address
	controller, serviceAccount := strings.CutPrefix(b.ControllerSubjectID, "service_account:")
	return r.Version == OwnerStatusVersion && jwsv1.ValidJTI(r.Nonce) && b.InstallationID == installation &&
		!(r.IncludeCNPGMetrics && r.IncludeCNPGLogs) &&
		jwsv1.ValidID(installation) && jwsv1.ValidID(a.AccountID) && jwsv1.ValidID(a.ProjectID) &&
		jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID) &&
		databaseidentity.ValidRequestID(b.RequestID) && databaseidentity.ValidSourceID(b.SourceID) &&
		b.SourceID == databaseidentity.SourceID(installation, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, b.RequestID) &&
		b.Class == spec.DatabaseClassPostgresSmall && serviceAccount && jwsv1.ValidID(controller) &&
		b.Revision > 0 && b.AssignmentGeneration > 0 && basisDigest.MatchString(b.SpecDigest) &&
		basisDigest.MatchString(b.ProtectedTargetsDigest)
}

func (r OwnerStatusReply) Valid(request OwnerStatusRequest) bool {
	obs, b := r.Observation, request.Basis
	phase, _ := Condition(obs.Reason)
	return r.Request == request && obs.Basis == b && jwsv1.ValidJTI(obs.AdmissionDecisionID) &&
		validCNPGOwnership(request.IncludeCNPGMetrics, obs.CNPGMetrics, obs, phase, r.EvaluatedAt) &&
		validCNPGOwnership(request.IncludeCNPGLogs, obs.CNPGLogs, obs, phase, r.EvaluatedAt) &&
		basisDigest.MatchString(obs.AdmissionSpecDigest) &&
		obs.AdmissionRevision > 0 && obs.AdmissionRevision <= b.Revision &&
		(obs.AdmissionRevision != b.Revision || obs.AdmissionSpecDigest == b.SpecDigest) &&
		obs.AdmissionAssignmentGeneration > 0 && obs.AdmissionAssignmentGeneration <= b.AssignmentGeneration &&
		(phase == Pending || phase == Failed || phase == Ready) && obs.SQLReachable == (phase == Ready) &&
		FreshWindow(obs.ObservedAt, r.EvaluatedAt, obs.FreshUntil)
}

func validCNPGOwnership(requested bool, proof *contract.Ownership, obs Observation, phase string, at time.Time) bool {
	return proof == nil || requested && phase == Ready && proof.Valid(at) &&
		!proof.ObservedAt.After(obs.ObservedAt) && !proof.FreshUntil.After(obs.FreshUntil)
}

// DecodeOwnerStatusPacket accepts only the exact JSON emitted by these peers.
// Comparing the encoded form rejects duplicate, unknown and alternate fields.
func DecodeOwnerStatusPacket[T OwnerStatusRequest | OwnerStatusReply](raw []byte, packet *T) bool {
	if len(raw) > OwnerStatusLimit || json.Unmarshal(raw, packet) != nil {
		return false
	}
	expected, err := json.Marshal(packet)
	return err == nil && bytes.Equal(raw, expected)
}
