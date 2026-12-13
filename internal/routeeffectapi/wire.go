// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeeffectapi

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	version    = 1
	timeLayout = routeledger.ObservationTimeLayout

	closeGate               = "close-gate"
	measureClosed           = "measure-closed"
	attestClosed            = "attest-closed"
	openGate                = "open-gate"
	readOpen                = "read-open"
	withdraw                = "withdraw"
	publishPool             = "publish-pool"
	resolvePublishPool      = "resolve-publish-pool"
	resolvePriorPublishPool = "resolve-prior-publish-pool"
	restorePool             = "restore-pool"
	enableRollout           = "enable-rollout"
	enableRolloutChecked    = "enable-rollout-checked"
	readRollout             = "read-rollout"
	readSlot                = "read-slot"
	reserveSlot             = "reserve-slot"
	settleSlot              = "settle-slot"
)

var (
	digestPattern      = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	attestationPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+$`)
)

type request struct {
	action              string
	pair                pairWire
	observedAt          time.Time
	proofs              []fenceproof.Proof
	instanceIDs         []string
	removedAtRevision   decimal
	expectedEdgeVersion decimal
	commandID           string
	targetID            string
	changeDigest        string
	slotEpoch           decimal
	rolloutRouteID      string
	rolloutRouteVersion string
	rolloutSlots        []routeledger.DeploymentSlot
	intentDigest        string
	priorFence          priorFenceWire
}

func decodeRequest(raw []byte) (request, error) {
	if !utf8.Valid(raw) {
		return request{}, routeledger.ErrInvalid
	}
	fields := decodeObject(raw, 9)
	var r request
	var protocol int
	if !fields.decode("version", &protocol) || protocol != version ||
		!fields.decode("action", &r.action) || !fields.decode("pair", &r.pair) {
		return request{}, routeledger.ErrInvalid
	}
	var valid bool
	switch r.action {
	case closeGate, measureClosed, readOpen, enableRollout, readRollout:
		valid = len(fields) == 3
	case enableRolloutChecked:
		valid = r.decodeRolloutLayout(fields)
	case attestClosed, openGate:
		r.observedAt, valid = decodeObservedAt(fields)
		if !valid {
			return request{}, routeledger.ErrInvalid
		}
		if r.action == attestClosed {
			valid = len(fields) == 4
		} else {
			r.proofs = decodeProofs(fields["proofs"])
			valid = len(fields) == 5 && len(r.proofs) != 0
		}
	case withdraw, publishPool, restorePool, resolvePublishPool, resolvePriorPublishPool:
		valid = r.decodePoolChange(fields)
	case readSlot, reserveSlot, settleSlot:
		valid = r.decodeSlotChange(fields)
	}
	if !valid {
		return request{}, routeledger.ErrInvalid
	}
	return r, nil
}

func (r *request) decodeSlotChange(fields jsonFields) bool {
	if !fields.decode("targetId", &r.targetID) || !jwsv1.ValidID(r.targetID) {
		return false
	}
	if r.action == readSlot {
		return len(fields) == 4
	}
	if len(fields) != 7 || !fields.decode("commandId", &r.commandID) || !jwsv1.ValidID(r.commandID) ||
		!fields.decode("changeDigest", &r.changeDigest) || !digestPattern.MatchString(r.changeDigest) {
		return false
	}
	if r.action == reserveSlot {
		return fields.decode("previousEpoch", &r.slotEpoch) && r.slotEpoch >= 0
	}
	return fields.decode("epoch", &r.slotEpoch) && r.slotEpoch > 0
}

func (r *request) decodePoolChange(fields jsonFields) bool {
	if !fields.decode("expectedEdgeVersion", &r.expectedEdgeVersion) || r.expectedEdgeVersion <= 0 ||
		!fields.decode("commandId", &r.commandID) || !jwsv1.ValidID(r.commandID) {
		return false
	}
	if (r.action == withdraw || r.action == restorePool) && (!fields.decode("removedAtRevision", &r.removedAtRevision) ||
		r.removedAtRevision < 2 || r.removedAtRevision > r.pair.Revision) {
		return false
	}
	if r.action == withdraw {
		return len(fields) == 6
	}
	required := 7
	resolution := r.action == resolvePublishPool || r.action == resolvePriorPublishPool
	if r.action == restorePool || resolution {
		required++
	}
	if resolution && (!fields.decode("intentDigest", &r.intentDigest) ||
		!digestPattern.MatchString(r.intentDigest)) {
		return false
	}
	if r.action == resolvePriorPublishPool {
		required++
		if !fields.decode("priorFence", &r.priorFence) {
			return false
		}
	}
	if len(fields) != required {
		return false
	}
	var valid bool
	r.observedAt, valid = decodeObservedAt(fields)
	if !valid {
		return false
	}
	r.instanceIDs = decodeInstanceIDs(fields["instanceIds"])
	return len(r.instanceIDs) != 0
}

func decodeObservedAt(fields jsonFields) (time.Time, bool) {
	var observed string
	if !fields.decode("observedAt", &observed) {
		return time.Time{}, false
	}
	at, err := time.Parse(timeLayout, observed)
	return at, err == nil && at.Unix() > 0 && at.Format(timeLayout) == observed && at.Nanosecond()%int(time.Millisecond) == 0
}

func decodeInstanceIDs(raw []byte) []string {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		return nil
	}
	var ids []string
	seen := make(map[string]struct{})
	for decoder.More() {
		var id string
		if len(ids) == routeledger.MaxPoolInstances || decoder.Decode(&id) != nil || !jwsv1.ValidID(id) {
			return nil
		}
		if _, duplicate := seen[id]; duplicate {
			return nil
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
		return nil
	}
	return ids
}

type decimal int64

func (d *decimal) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return routeledger.ErrInvalid
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || strconv.FormatInt(value, 10) != text {
		return routeledger.ErrInvalid
	}
	*d = decimal(value)
	return nil
}

func (d decimal) MarshalJSON() ([]byte, error) {
	return json.Marshal(strconv.FormatInt(int64(d), 10))
}

type pairWire struct {
	Generation    decimal `json:"assignmentGeneration"`
	Revision      decimal `json:"specRevision"`
	TargetsDigest string  `json:"protectedTargetsDigest"`
}

func (p *pairWire) UnmarshalJSON(raw []byte) error {
	fields := decodeObject(raw, 3)
	if len(fields) != 3 || !fields.decode("assignmentGeneration", &p.Generation) || p.Generation == 0 ||
		!fields.decode("specRevision", &p.Revision) || !fields.decode("protectedTargetsDigest", &p.TargetsDigest) ||
		!digestPattern.MatchString(p.TargetsDigest) {
		return routeledger.ErrInvalid
	}
	return nil
}

func (p pairWire) fence(controllerID string) routeledger.Fence {
	return routeledger.Fence{Generation: int64(p.Generation), Revision: int64(p.Revision),
		TargetsDigest: p.TargetsDigest, ControllerID: controllerID}
}

type priorFenceWire struct {
	Pair         pairWire `json:"pair"`
	ControllerID string   `json:"controllerId"`
}

func (f *priorFenceWire) UnmarshalJSON(raw []byte) error {
	fields := decodeObject(raw, 2)
	if len(fields) != 2 || !fields.decode("pair", &f.Pair) || f.Pair.Revision <= 0 ||
		!fields.decode("controllerId", &f.ControllerID) || !jwsv1.ValidID(f.ControllerID) {
		return routeledger.ErrInvalid
	}
	return nil
}

type targetWire store.FenceTarget

func (t *targetWire) UnmarshalJSON(raw []byte) error {
	fields := decodeObject(raw, 2)
	if len(fields) != 2 || !fields.decode("kind", &t.Kind) || !fields.decode("targetId", &t.TargetID) ||
		!jwsv1.ValidID(t.TargetID) {
		return routeledger.ErrInvalid
	}
	switch t.Kind {
	case "jobs", "routes", "workloads":
		return nil
	default:
		return routeledger.ErrInvalid
	}
}

type proofWire struct {
	Target      targetWire `json:"target"`
	Mechanism   string     `json:"mechanism"`
	EvidenceRef string     `json:"evidenceRef"`
	Attestation string     `json:"attestation"`
}

func (p *proofWire) UnmarshalJSON(raw []byte) error {
	fields := decodeObject(raw, 4)
	if len(fields) != 4 || !fields.decode("target", &p.Target) || !fields.decode("mechanism", &p.Mechanism) ||
		(p.Mechanism != routeledger.FenceMechanism && p.Mechanism != "previous_writer_stopped") ||
		!fields.decode("evidenceRef", &p.EvidenceRef) || !jwsv1.ValidID(p.EvidenceRef) ||
		!fields.decode("attestation", &p.Attestation) || !validAttestation(p.Attestation) {
		return routeledger.ErrInvalid
	}
	return nil
}

func validAttestation(value string) bool {
	return len(value) <= fenceproof.MaxAttestationBytes && attestationPattern.MatchString(value)
}

func decodeProofs(raw []byte) []fenceproof.Proof {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		return nil
	}
	var proofs []fenceproof.Proof
	targets := make(map[store.FenceTarget]struct{})
	for decoder.More() {
		var value proofWire
		if len(proofs) == store.MaxFenceTargets || decoder.Decode(&value) != nil {
			return nil
		}
		target := store.FenceTarget(value.Target)
		if _, duplicate := targets[target]; duplicate {
			return nil
		}
		targets[target] = struct{}{}
		proofs = append(proofs, fenceproof.Proof{Target: target, Mechanism: value.Mechanism,
			EvidenceRef: value.EvidenceRef, Attestation: value.Attestation})
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim(']') {
		return nil
	}
	return proofs
}

// jsonFields хранит точное имя и присутствие поля на каждом уровне запроса.
type jsonFields map[string]json.RawMessage

func decodeObject(raw []byte, limit int) jsonFields {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	fields := make(jsonFields, limit)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || len(fields) == limit || fields[name] != nil {
			return nil
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil || bytes.Equal(value, []byte("null")) {
			return nil
		}
		fields[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil
	}
	return fields
}

func (f jsonFields) decode(name string, destination any) bool {
	raw, present := f[name]
	return present && json.Unmarshal(raw, destination) == nil
}

type response struct {
	Version     int                 `json:"version"`
	Action      string              `json:"action"`
	Gate        *gateWire           `json:"gate,omitempty"`
	Measurement *measurementWire    `json:"measurement,omitempty"`
	Proof       *proofWire          `json:"proof,omitempty"`
	EdgeVersion decimal             `json:"edgeVersion,omitempty"`
	Slot        *slotWire           `json:"slot,omitempty"`
	Rollout     *rolloutWire        `json:"rollout,omitempty"`
	Resolution  *poolResolutionWire `json:"resolution,omitempty"`
}

type gateWire struct {
	Pair              pairWire `json:"pair"`
	Open              bool     `json:"open"`
	EdgeVersion       decimal  `json:"edgeVersion"`
	RemovedAtRevision decimal  `json:"removedAtRevision,omitempty"`
}

func gateResult(expected routeledger.Fence, actual routeledger.FenceState, requireOpen bool) (*gateWire, error) {
	removedAt := actual.RemovedAtRevision
	if actual.Fence != expected || actual.EdgeVersion <= 0 || (requireOpen && !actual.Open) ||
		(removedAt != 0 && (removedAt < 2 || removedAt > expected.Revision)) {
		return nil, routeledger.ErrUnavailable
	}
	fence := actual.Fence
	return &gateWire{Pair: pairWire{Generation: decimal(fence.Generation), Revision: decimal(fence.Revision),
		TargetsDigest: fence.TargetsDigest}, Open: actual.Open, EdgeVersion: decimal(actual.EdgeVersion),
		RemovedAtRevision: decimal(removedAt)}, nil
}

type measurementWire struct {
	ClosedAt    string `json:"closedAt"`
	EvidenceRef string `json:"evidenceRef"`
}

func measurementResult(expected routeledger.Fence, value routeledger.ClosedFence) (*measurementWire, error) {
	closedAt := value.ClosedAt.UTC()
	if value.Fence != expected || !closedEvidenceRef(value.EvidenceRef) || closedAt.Unix() <= 0 || closedAt.Year() > 9999 {
		return nil, routeledger.ErrUnavailable
	}
	return &measurementWire{ClosedAt: closedAt.Format(timeLayout), EvidenceRef: value.EvidenceRef}, nil
}

func proofResult(scope routeledger.Scope, value fenceproof.Proof) (*proofWire, error) {
	if value.Target != (store.FenceTarget{Kind: "routes", TargetID: scope.TargetID}) ||
		value.Mechanism != routeledger.FenceMechanism || !closedEvidenceRef(value.EvidenceRef) || !validAttestation(value.Attestation) {
		return nil, routeledger.ErrUnavailable
	}
	return &proofWire{Target: targetWire(value.Target), Mechanism: value.Mechanism,
		EvidenceRef: value.EvidenceRef, Attestation: value.Attestation}, nil
}

func closedEvidenceRef(ref string) bool {
	digest, ok := strings.CutPrefix(ref, "fence-")
	return ok && digestPattern.MatchString("sha256:"+digest)
}
