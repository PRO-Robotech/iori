// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package scopedeffect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

const Version = 1

var errPacket = errors.New("invalid scoped effect packet")

type Request struct {
	Version        int                                      `json:"version"`
	Opening        string                                   `json:"opening"`
	Step           uint16                                   `json:"step"`
	SelectorDigest string                                   `json:"selector_digest"`
	Predecessors   []workloadobservation.ObservationOutcome `json:"predecessors"`
}

// Encode returns the strict canonical packet for the protected owner call.
func (r Request) Encode() ([]byte, error) {
	if r.Predecessors == nil {
		r.Predecessors = []workloadobservation.ObservationOutcome{}
	}
	if !r.valid() {
		return nil, errPacket
	}
	return canonical(r)
}

func (r Request) valid() bool {
	return r.Version == Version && r.Opening != "" && r.Step > 0 && r.Step <= walauthority.MaxObservationSteps &&
		workloaddelivery.ValidMaterialDigest(r.SelectorDigest) && r.Predecessors != nil && len(r.Predecessors) < int(r.Step)
}

// Selection is the exact physical fence requested by a fixed Effect step.
// The installation and signed target supply its fields.
type Selection struct {
	InstallationID string `json:"installation_id"`
	OwnerID        string `json:"owner_id"`
	TargetID       string `json:"target_id"`
	AccountID      string `json:"account_id"`
	ProjectID      string `json:"project_id"`
	ApplicationID  string `json:"application_id"`
	EnvironmentID  string `json:"environment_id"`
	ClusterID      string `json:"cluster_id"`
	ControllerID   string `json:"controller_id"`
	Generation     string `json:"generation"`
	Revision       string `json:"revision"`
	TargetsDigest  string `json:"targets_digest"`
}

func SelectionFor(key workloadfence.Key, target workloadobservation.ObservationTarget) (Selection, error) {
	scope := target.Scope
	if key.Address != scope.Address || key.TargetID != target.WorkloadTargetID {
		return Selection{}, errPacket
	}
	s := Selection{
		InstallationID: key.InstallationID, OwnerID: key.OwnerID, TargetID: key.TargetID,
		AccountID: key.Address.AccountID, ProjectID: key.Address.ProjectID,
		ApplicationID: key.Address.ApplicationID, EnvironmentID: key.Address.EnvironmentID,
		ClusterID: target.ClusterID, ControllerID: target.ControllerID,
		Generation: strconv.FormatInt(scope.AssignmentGeneration, 10), Revision: strconv.FormatInt(scope.SpecRevision, 10),
		TargetsDigest: scope.ProtectedTargetsDigest,
	}
	if !s.valid() {
		return Selection{}, errPacket
	}
	return s, nil
}

func (s Selection) valid() bool {
	return jwsv1.ValidID(s.InstallationID) && jwsv1.ValidID(s.OwnerID) && jwsv1.ValidID(s.TargetID) &&
		jwsv1.ValidID(s.AccountID) && jwsv1.ValidID(s.ProjectID) &&
		jwsv1.ValidApplicationID(s.ApplicationID) && jwsv1.ValidEnvironmentID(s.EnvironmentID) &&
		jwsv1.ValidID(s.ClusterID) && jwsv1.ValidID(s.ControllerID) && validPositiveDecimal(s.Generation) &&
		validPositiveDecimal(s.Revision) && workloaddelivery.ValidMaterialDigest(s.TargetsDigest)
}

func validPositiveDecimal(value string) bool {
	n, err := strconv.ParseInt(value, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == value
}

func (s Selection) Digest() (string, error) {
	if !s.valid() {
		return "", errPacket
	}
	return packetDigest("iori-scoped-effect-selector/v1\x00", s)
}

type Result struct {
	Selection       Selection                `json:"selection"`
	State           workloadfence.FenceState `json:"state"`
	UnresolvedCount int                      `json:"unresolved_count"`
	InventoryDigest string                   `json:"inventory_digest"`
	SnapshotID      string                   `json:"snapshot_id"`
	MeasuredAt      time.Time                `json:"measured_at"`
	ReadAt          time.Time                `json:"read_at"`
	InstalledAt     time.Time                `json:"installed_at"`
}

func (r Result) Digest() (string, error) {
	if !r.Selection.valid() || r.State != workloadfence.Open || r.UnresolvedCount != 0 ||
		!workloaddelivery.ValidMaterialDigest(r.InventoryDigest) || !jwsv1.ValidID(r.SnapshotID) ||
		r.InstalledAt.IsZero() || r.MeasuredAt.Before(r.InstalledAt) || r.ReadAt.Before(r.MeasuredAt) {
		return "", errPacket
	}
	return packetDigest("iori-scoped-effect-result/v1\x00", r)
}

type Response struct {
	Version int                           `json:"version"`
	Claim   walauthority.ObservationClaim `json:"claim"`
	Result  Result                        `json:"result"`
	Receipt string                        `json:"receipt"`
}

// DecodeResponse checks the full typed result and derives the receipt input.
// The caller verifies the outcome in its authenticated observation graph.
func DecodeResponse(raw []byte, want Selection) (Response, workloadobservation.ObservationOutcome, error) {
	var response Response
	if !jwsv1.DecodeCanonical(raw, &response) || response.Version != Version || response.Receipt == "" ||
		response.Result.Selection != want || response.Claim.Step == 0 || response.Claim.Step > walauthority.MaxObservationSteps ||
		!jwsv1.ValidJTI(response.Claim.Nonce.String()) || response.Claim.Binding == ([sha256.Size]byte{}) ||
		response.Claim.ClaimedAt.IsZero() || response.Result.MeasuredAt.Before(response.Claim.ClaimedAt) {
		return Response{}, workloadobservation.ObservationOutcome{}, errPacket
	}
	digest, err := response.Result.Digest()
	if err != nil {
		return Response{}, workloadobservation.ObservationOutcome{}, err
	}
	return response, workloadobservation.ObservationOutcome{Claim: response.Claim, ResultDigest: digest,
		MeasuredAt: response.Result.MeasuredAt, Receipt: response.Receipt}, nil
}

func packetDigest(domain string, value any) (string, error) {
	payload, err := canonical(value)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(append([]byte(domain), payload...))
	return "sha256:" + hex.EncodeToString(digest[:]), nil
}

func canonical(value any) ([]byte, error) {
	wire, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(wire)
}
