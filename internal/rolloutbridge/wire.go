// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"bytes"
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"unicode/utf8"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const wireVersion = 1

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// All int64 fields use exact decimal strings, including epochs above 2^53.
type decimal int64

func (d decimal) MarshalJSON() ([]byte, error) {
	return json.Marshal(strconv.FormatInt(int64(d), 10))
}

func (d *decimal) UnmarshalJSON(raw []byte) error {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return routeledger.ErrInvalid
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number < 0 || strconv.FormatInt(number, 10) != value {
		return routeledger.ErrInvalid
	}
	*d = decimal(number)
	return nil
}

type addressWire struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

type scopeWire struct {
	InstallationID string      `json:"installationId"`
	TargetID       string      `json:"targetId"`
	RouteID        string      `json:"routeId"`
	RouteVersion   string      `json:"routeVersion"`
	Address        addressWire `json:"address"`
}

func wireScope(scope routeledger.Scope) scopeWire {
	return scopeWire{InstallationID: scope.InstallationID, TargetID: scope.TargetID, RouteID: scope.RouteID,
		RouteVersion: scope.RouteVersion, Address: addressWire(scope.Address)}
}

func (s scopeWire) scope() routeledger.Scope {
	return routeledger.Scope{InstallationID: s.InstallationID, TargetID: s.TargetID, RouteID: s.RouteID,
		RouteVersion: s.RouteVersion, Address: store.Address(s.Address)}
}

type fenceWire struct {
	Generation    decimal `json:"assignmentGeneration"`
	Revision      decimal `json:"specRevision"`
	TargetsDigest string  `json:"protectedTargetsDigest"`
	ControllerID  string  `json:"controllerId"`
}

func wireFence(fence routeledger.Fence) fenceWire {
	return fenceWire{Generation: decimal(fence.Generation), Revision: decimal(fence.Revision),
		TargetsDigest: fence.TargetsDigest, ControllerID: fence.ControllerID}
}

func (f fenceWire) fence() routeledger.Fence {
	return routeledger.Fence{Generation: int64(f.Generation), Revision: int64(f.Revision),
		TargetsDigest: f.TargetsDigest, ControllerID: f.ControllerID}
}

func (f fenceWire) valid() bool {
	return f.Generation > 0 && f.Revision > 0 && digestPattern.MatchString(f.TargetsDigest) && jwsv1.ValidID(f.ControllerID)
}

type slotWire struct {
	TargetID      string `json:"targetId"`
	ClusterID     string `json:"clusterId"`
	NamespaceUID  string `json:"namespaceUid"`
	DeploymentUID string `json:"deploymentUid"`
}

type changeWire struct {
	TargetID      string  `json:"targetId"`
	CommandID     string  `json:"commandId"`
	ChangeDigest  string  `json:"changeDigest"`
	PreviousEpoch decimal `json:"previousEpoch"`
}

type editWire struct {
	Slot   slotWire   `json:"slot"`
	Fence  fenceWire  `json:"fence"`
	Change changeWire `json:"change"`
	Epoch  decimal    `json:"epoch"`
}

func wireEdit(edit routeledger.SlotEdit) editWire {
	change := edit.Change
	return editWire{Slot: slotWire(edit.Slot), Fence: wireFence(edit.Fence), Epoch: decimal(edit.Epoch),
		Change: changeWire{TargetID: change.TargetID, CommandID: change.CommandID, ChangeDigest: change.ChangeDigest,
			PreviousEpoch: decimal(change.PreviousEpoch)}}
}

func (e editWire) edit() routeledger.SlotEdit {
	return routeledger.SlotEdit{Slot: routeledger.DeploymentSlot(e.Slot), Fence: e.Fence.fence(), Epoch: int64(e.Epoch),
		Change: routeledger.SlotChange{TargetID: e.Change.TargetID, CommandID: e.Change.CommandID,
			ChangeDigest: e.Change.ChangeDigest, PreviousEpoch: int64(e.Change.PreviousEpoch)}}
}

func (e editWire) valid() bool {
	return jwsv1.ValidID(e.Slot.TargetID) && jwsv1.ValidID(e.Slot.ClusterID) && jwsv1.ValidID(e.Slot.NamespaceUID) &&
		jwsv1.ValidID(e.Slot.DeploymentUID) && e.Fence.valid() && e.Change.TargetID == e.Slot.TargetID &&
		jwsv1.ValidID(e.Change.CommandID) && digestPattern.MatchString(e.Change.ChangeDigest) &&
		e.Change.PreviousEpoch >= 0 && e.Change.PreviousEpoch < math.MaxInt64 && e.Epoch == e.Change.PreviousEpoch+1
}

type permitRequest struct {
	Version      int       `json:"version"`
	Scope        scopeWire `json:"scope"`
	Fence        fenceWire `json:"fence"`
	TargetID     string    `json:"targetId"`
	CommandID    string    `json:"commandId"`
	ChangeDigest string    `json:"changeDigest"`
}

func (r permitRequest) valid() bool {
	return r.Version == wireVersion && r.Scope.scope().Valid() && r.Fence.valid() && jwsv1.ValidID(r.TargetID) &&
		jwsv1.ValidID(r.CommandID) && digestPattern.MatchString(r.ChangeDigest)
}

func (r permitRequest) matches(reply permitResponse) bool {
	edit := reply.Edit
	return reply.Version == wireVersion && r.Scope == reply.Scope && edit.valid() && r.Fence == edit.Fence &&
		r.TargetID == edit.Slot.TargetID && r.CommandID == edit.Change.CommandID && r.ChangeDigest == edit.Change.ChangeDigest
}

type permitResponse struct {
	Version int       `json:"version"`
	Scope   scopeWire `json:"scope"`
	Edit    editWire  `json:"edit"`
}

type appliedRequest struct {
	Version  int       `json:"version"`
	Scope    scopeWire `json:"scope"`
	Fence    fenceWire `json:"fence"`
	TargetID string    `json:"targetId"`
}

func (r appliedRequest) valid() bool {
	return r.Version == wireVersion && r.Scope.scope().Valid() && r.Fence.valid() && jwsv1.ValidID(r.TargetID)
}

func (r appliedRequest) matches(reply appliedResponse) bool {
	edit := reply.Edit
	return reply.Version == wireVersion && r.Scope == reply.Scope && edit.valid() && r.Fence == edit.Fence &&
		r.TargetID == edit.Slot.TargetID
}

type appliedResponse struct {
	Version int       `json:"version"`
	Scope   scopeWire `json:"scope"`
	Edit    editWire  `json:"edit"`
}

type settlementRequest struct {
	Version int       `json:"version"`
	Scope   scopeWire `json:"scope"`
	Edit    editWire  `json:"edit"`
}

func (r settlementRequest) valid() bool {
	return r.Version == wireVersion && r.Scope.scope().Valid() && r.Edit.valid()
}

type settlementResponse struct {
	Version int                        `json:"version"`
	Scope   scopeWire                  `json:"scope"`
	Edit    editWire                   `json:"edit"`
	Result  routeledger.SlotEditResult `json:"result"`
}

func validResult(result routeledger.SlotEditResult) bool {
	return result == routeledger.SlotApplied || result == routeledger.SlotStopped
}

// Compare canonical spellings to reject duplicate names, absent fields,
// nulls, extra fields and case aliases at every level of the closed schema.
func decodeWire(raw []byte, target any) bool {
	if !utf8.Valid(raw) || json.Unmarshal(raw, target) != nil {
		return false
	}
	expected, err := json.Marshal(target)
	if err != nil {
		return false
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return false
	}
	canonicalExpected, err := jcs.Transform(expected)
	return err == nil && bytes.Equal(canonical, canonicalExpected)
}
