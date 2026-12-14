// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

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
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	version    = 1
	timeLayout = "2006-01-02T15:04:05.000000000Z"

	closeGate     = "close"
	pending       = "pending"
	seal          = "seal"
	start         = "start"
	settle        = "settle"
	measureClosed = "measure_closed"
	attestClosed  = "attest_closed"
	openGate      = "open"
	readOpen      = "read_open"
)

var (
	namePattern        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	digestPattern      = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	attestationPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+$`)
)

type request struct {
	action           string
	pair             pairWire
	componentID      string
	runKey           string
	definitionDigest string
	open             bool
	observedAt       time.Time
	proofs           []fenceproof.Proof
}

func decodeRequest(raw []byte) (request, error) {
	if !utf8.Valid(raw) {
		return request{}, jobledger.ErrInvalid
	}
	var r request
	var protocol int
	fields := decodeObject(raw, 6)
	if !fields.decode("version", &protocol) || protocol != version ||
		!fields.decode("action", &r.action) || !fields.decode("pair", &r.pair) {
		return request{}, jobledger.ErrInvalid
	}
	var valid bool
	switch r.action {
	case closeGate, pending, measureClosed, readOpen:
		valid = len(fields) == 3
	case seal, start, settle:
		valid = fields.decode("componentId", &r.componentID) && namePattern.MatchString(r.componentID) &&
			fields.decode("runKey", &r.runKey) && jwsv1.ValidID(r.runKey)
		switch r.action {
		case seal:
			valid = valid && len(fields) == 5
		case settle:
			valid = valid && len(fields) == 6 && fields.decode("open", &r.open)
		case start:
			valid = valid && len(fields) == 6 && r.pair.Revision > 0 &&
				fields.decode("definitionDigest", &r.definitionDigest) && digestPattern.MatchString(r.definitionDigest)
		}
	case attestClosed, openGate:
		var observed string
		if !fields.decode("observedAt", &observed) {
			return request{}, jobledger.ErrInvalid
		}
		at, err := time.Parse(timeLayout, observed)
		if err != nil || at.Unix() <= 0 || at.Format(timeLayout) != observed || at.Nanosecond()%int(time.Millisecond) != 0 {
			return request{}, jobledger.ErrInvalid
		}
		r.observedAt = at
		if r.action == attestClosed {
			valid = len(fields) == 4
		} else {
			r.proofs = decodeProofs(fields["proofs"])
			valid = len(fields) == 5 && len(r.proofs) != 0
		}
	}
	if !valid {
		return request{}, jobledger.ErrInvalid
	}
	return r, nil
}

type decimal int64

func (d *decimal) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return jobledger.ErrInvalid
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || strconv.FormatInt(value, 10) != text {
		return jobledger.ErrInvalid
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
		return jobledger.ErrInvalid
	}
	return nil
}

func (p pairWire) domain() jobledger.Pair {
	return jobledger.Pair{Generation: int64(p.Generation), Revision: int64(p.Revision), TargetsDigest: p.TargetsDigest}
}

type targetWire store.FenceTarget

func (t *targetWire) UnmarshalJSON(raw []byte) error {
	fields := decodeObject(raw, 2)
	if len(fields) != 2 || !fields.decode("kind", &t.Kind) || !fields.decode("targetId", &t.TargetID) ||
		!jwsv1.ValidID(t.TargetID) {
		return jobledger.ErrInvalid
	}
	switch t.Kind {
	case "jobs", "routes", "workloads":
		return nil
	default:
		return jobledger.ErrInvalid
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
		(p.Mechanism != jobledger.FenceMechanism && p.Mechanism != "previous_writer_stopped") ||
		!fields.decode("evidenceRef", &p.EvidenceRef) || !jwsv1.ValidID(p.EvidenceRef) ||
		!fields.decode("attestation", &p.Attestation) || !validAttestation(p.Attestation) {
		return jobledger.ErrInvalid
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

// jsonFields сохраняет точное имя и наличие каждого поля, включая нулевые значения.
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
	Version     int              `json:"version"`
	Action      string           `json:"action"`
	Gate        *gateWire        `json:"gate,omitempty"`
	Pending     *[]entryWire     `json:"pending,omitempty"`
	Entry       *entryWire       `json:"entry,omitempty"`
	Outcome     *outcomeWire     `json:"outcome,omitempty"`
	Measurement *measurementWire `json:"measurement,omitempty"`
	Proof       *proofWire       `json:"proof,omitempty"`
}

type gateWire struct {
	Pair pairWire `json:"pair"`
	Open bool     `json:"open"`
}

func gateResult(expected, actual jobledger.Gate, requireOpen bool) (*gateWire, error) {
	if actual.Scope != expected.Scope || actual.Pair != expected.Pair || actual.ControllerID != expected.ControllerID ||
		(requireOpen && !actual.Open) {
		return nil, jobledger.ErrUnavailable
	}
	pair := actual.Pair
	return &gateWire{Pair: pairWire{Generation: decimal(pair.Generation), Revision: decimal(pair.Revision),
		TargetsDigest: pair.TargetsDigest}, Open: actual.Open}, nil
}

type entryWire struct {
	ComponentID string          `json:"componentId"`
	RunKey      string          `json:"runKey"`
	State       jobledger.State `json:"state"`
}

type outcomeWire struct {
	ComponentID          string          `json:"componentId"`
	RunKey               string          `json:"runKey"`
	RunDefinitionDigest  string          `json:"runDefinitionDigest"`
	ExecutionEvidenceRef string          `json:"executionEvidenceRef"`
	SourceGeneration     decimal         `json:"sourceGeneration"`
	SourceRevision       decimal         `json:"sourceRevision"`
	State                jobledger.State `json:"state"`
	ImageDigest          string          `json:"imageDigest"`
	RuntimeImageDigest   string          `json:"runtimeImageDigest"`
	CompletedAt          string          `json:"completedAt"`
}

func outcomeResult(gate jobledger.Gate, key jobledger.Key, record jobledger.OutcomeRecord) (*outcomeWire, error) {
	ticket, outcome := record.Ticket, record.Outcome
	if ticket.Key != key || ticket.Scope != gate.Scope || ticket.Pair.Generation < 1 ||
		ticket.Pair.Generation > gate.Pair.Generation || ticket.Pair.Revision < 1 || ticket.Pair.Revision > gate.Pair.Revision ||
		(outcome.State != jobledger.Succeeded && outcome.State != jobledger.Failed) ||
		!digestPattern.MatchString(ticket.DefinitionDigest) || !digestPattern.MatchString(ticket.ImageDigest) ||
		!digestPattern.MatchString(outcome.RuntimeImageDigest) || !jwsv1.ValidID(outcome.ExecutionEvidenceRef) ||
		outcome.CompletedAt.Unix() <= 0 || outcome.CompletedAt.UTC().Year() > 9999 {
		return nil, jobledger.ErrUnavailable
	}
	return &outcomeWire{
		ComponentID: key.ComponentID, RunKey: key.RunKey, RunDefinitionDigest: ticket.DefinitionDigest,
		ExecutionEvidenceRef: outcome.ExecutionEvidenceRef, SourceGeneration: decimal(ticket.Pair.Generation),
		SourceRevision: decimal(ticket.Pair.Revision), State: outcome.State, ImageDigest: ticket.ImageDigest,
		RuntimeImageDigest: outcome.RuntimeImageDigest, CompletedAt: outcome.CompletedAt.UTC().Format(timeLayout),
	}, nil
}

func entryResult(scope jobledger.Scope, entry jobledger.Entry) (*entryWire, error) {
	key := entry.Ticket.Key
	if entry.Ticket.Scope != scope || key.InstallationID != scope.InstallationID || key.Address != scope.Address ||
		!namePattern.MatchString(key.ComponentID) || !jwsv1.ValidID(key.RunKey) {
		return nil, jobledger.ErrUnavailable
	}
	switch entry.State {
	case jobledger.Reserved, jobledger.Created, jobledger.Fenced:
		return &entryWire{ComponentID: key.ComponentID, RunKey: key.RunKey, State: entry.State}, nil
	default:
		return nil, jobledger.ErrUnavailable
	}
}

func pendingResult(scope jobledger.Scope, entries []jobledger.Entry) (*[]entryWire, error) {
	// Та же верхняя граница, что и у полного снимка Pending в журнале PostgreSQL.
	const maxPendingEntries = 1024
	if len(entries) > maxPendingEntries {
		return nil, jobledger.ErrUnavailable
	}
	reply := make([]entryWire, 0, len(entries))
	for _, entry := range entries {
		projected, err := entryResult(scope, entry)
		if err != nil || entry.State == jobledger.Fenced {
			return nil, jobledger.ErrUnavailable
		}
		reply = append(reply, *projected)
	}
	return &reply, nil
}

type measurementWire struct {
	ReadyAt     string `json:"readyAt"`
	MeasuredAt  string `json:"measuredAt"`
	EvidenceRef string `json:"evidenceRef"`
}

func measurementResult(expected jobledger.Gate, value jobledger.ClosedFence) (*measurementWire, error) {
	ready, measured := value.ReadyAt.UTC(), value.MeasuredAt.UTC()
	// Первый замер может попасть между фактическим закрытием и ближайшей целой миллисекундой.
	if value.Gate != expected || !closedEvidenceRef(value.EvidenceRef) || ready.Unix() <= 0 || measured.Unix() <= 0 ||
		ready.Year() > 9999 || measured.Year() > 9999 || ready.Sub(measured) > time.Millisecond {
		return nil, jobledger.ErrUnavailable
	}
	return &measurementWire{ReadyAt: ready.Format(timeLayout), MeasuredAt: measured.Format(timeLayout),
		EvidenceRef: value.EvidenceRef}, nil
}

func proofResult(scope jobledger.Scope, value fenceproof.Proof) (*proofWire, error) {
	if value.Target != (store.FenceTarget{Kind: "jobs", TargetID: scope.TargetID}) ||
		value.Mechanism != jobledger.FenceMechanism || !closedEvidenceRef(value.EvidenceRef) || !validAttestation(value.Attestation) {
		return nil, jobledger.ErrUnavailable
	}
	return &proofWire{Target: targetWire(value.Target), Mechanism: value.Mechanism,
		EvidenceRef: value.EvidenceRef, Attestation: value.Attestation}, nil
}

func closedEvidenceRef(ref string) bool {
	digest, ok := strings.CutPrefix(ref, "fence-")
	return ok && digestPattern.MatchString("sha256:"+digest)
}
