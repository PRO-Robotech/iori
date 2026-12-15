// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadeffectapi

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	version    = 1
	timeLayout = "2006-01-02T15:04:05.000000000Z"
)

var (
	identityPattern    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	componentPattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	digestPattern      = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	attestationPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+$`)
)

type request struct {
	action       string
	pair         pairWire
	sequence     decimal
	observedAt   observationTime
	targets      targetList[targetWire]
	proofs       targetList[proofWire]
	componentID  string
	commandID    string
	changeDigest string
}

func decodeRequest(raw []byte) (request, error) {
	var r request
	if !utf8.Valid(raw) {
		return r, workloadfence.ErrInvalid
	}
	fields := decodeObject(raw, 6)
	var protocol int
	if !fields.decode("version", &protocol) || protocol != version || !fields.decode("action", &r.action) {
		return request{}, workloadfence.ErrInvalid
	}
	var valid bool
	switch r.action {
	case "current", "advance", "measure", "preview-retirement", "measure-retirement", "preview-deactivation":
		valid = len(fields) == 3 && fields.decode("pair", &r.pair)
	case "read-slot":
		valid = len(fields) == 4 && fields.decode("pair", &r.pair) && r.pair.Revision > 0 &&
			fields.decode("componentId", &r.componentID) && componentPattern.MatchString(r.componentID)
	case "preview":
		valid = r.ordinaryComponent(fields, 3) && fields.decode("pair", &r.pair)
	case "prepare":
		valid = len(fields) == 4 && fields.decode("pair", &r.pair) && fields.decode("expectedSequence", &r.sequence)
	case "attest":
		valid = len(fields) == 4 && fields.decode("pair", &r.pair) && fields.decode("observedAt", &r.observedAt)
	case "open":
		valid = len(fields) == 6 && fields.decode("expectedSequence", &r.sequence) && r.sequence > 0 &&
			fields.decode("observedAt", &r.observedAt) && fields.decode("targets", &r.targets) &&
			fields.decode("proofs", &r.proofs) && len(r.targets) == len(r.proofs)
	case "execute":
		valid = r.ordinaryComponent(fields, 5) && r.decodeCommand(fields)
	case "recover":
		valid = len(fields) == 6 && fields.decode("componentId", &r.componentID) && componentPattern.MatchString(r.componentID) &&
			r.decodeCommand(fields) && r.pair.Revision > 0
	case "retire", "deactivate":
		valid = len(fields) == 5 && r.decodeCommand(fields)
	}
	if !valid || ((r.action == "preview" || r.action == "execute" || r.isRetirement() || r.isDeactivation()) && r.pair.Revision == 0) {
		return request{}, workloadfence.ErrInvalid
	}
	return r, nil
}

func (r *request) ordinaryComponent(fields jsonFields, legacyFields int) bool {
	return len(fields) == legacyFields || (len(fields) == legacyFields+1 &&
		fields.decode("componentId", &r.componentID) && componentPattern.MatchString(r.componentID))
}

func (r *request) decodeCommand(fields jsonFields) bool {
	return fields.decode("pair", &r.pair) && fields.decode("commandId", &r.commandID) &&
		identityPattern.MatchString(r.commandID) && fields.decode("changeDigest", &r.changeDigest) &&
		digestPattern.MatchString(r.changeDigest)
}

func (r request) isRetirement() bool {
	return r.action == "retire" || r.action == "preview-retirement" || r.action == "measure-retirement"
}

func (r request) isDeactivation() bool {
	return r.action == "deactivate" || r.action == "preview-deactivation"
}

func (r request) barrier() workloadfence.BarrierSubmission {
	submission := workloadfence.BarrierSubmission{ObservedAt: r.observedAt.Time,
		Targets: make([]store.FenceTarget, 0, len(r.targets)), Proofs: make([]fenceproof.Proof, 0, len(r.proofs))}
	for _, item := range r.targets {
		submission.Targets = append(submission.Targets, store.FenceTarget(item))
	}
	for _, item := range r.proofs {
		submission.Proofs = append(submission.Proofs, fenceproof.Proof{
			Target: store.FenceTarget(item.Target), Mechanism: item.Mechanism,
			EvidenceRef: item.EvidenceRef, Attestation: item.Attestation,
		})
	}
	return submission
}

type decimal int64

func (d *decimal) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return workloadfence.ErrInvalid
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 || strconv.FormatInt(value, 10) != text {
		return workloadfence.ErrInvalid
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
		return workloadfence.ErrInvalid
	}
	return nil
}

func (p pairWire) domain() workloadfence.Pair {
	return workloadfence.Pair{Generation: int64(p.Generation), Revision: int64(p.Revision), TargetsDigest: p.TargetsDigest}
}

type observationTime struct{ time.Time }

func (t *observationTime) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return workloadfence.ErrInvalid
	}
	value, err := time.Parse(timeLayout, text)
	// The signed fence profile represents common time at millisecond precision.
	if err != nil || value.IsZero() || value.Year() <= 0 || value.Format(timeLayout) != text ||
		value.Nanosecond()%int(time.Millisecond) != 0 {
		return workloadfence.ErrInvalid
	}
	t.Time = value
	return nil
}

type targetWire store.FenceTarget

func (t *targetWire) UnmarshalJSON(raw []byte) error {
	fields := decodeObject(raw, 2)
	if len(fields) != 2 || !fields.decode("kind", &t.Kind) || !fields.decode("targetId", &t.TargetID) ||
		!identityPattern.MatchString(t.TargetID) {
		return workloadfence.ErrInvalid
	}
	switch t.Kind {
	case "workloads", "routes", "jobs":
		return nil
	default:
		return workloadfence.ErrInvalid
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
		(p.Mechanism != "fenced_at_owner" && p.Mechanism != "previous_writer_stopped") ||
		!fields.decode("evidenceRef", &p.EvidenceRef) || !identityPattern.MatchString(p.EvidenceRef) ||
		!fields.decode("attestation", &p.Attestation) || len(p.Attestation) > fenceproof.MaxAttestationBytes ||
		!attestationPattern.MatchString(p.Attestation) {
		return workloadfence.ErrInvalid
	}
	return nil
}

type targetList[T targetWire | proofWire] []T

func (l *targetList[T]) UnmarshalJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := decoder.Token(); err != nil || tok != json.Delim('[') {
		return workloadfence.ErrInvalid
	}
	for decoder.More() {
		var value T
		if len(*l) == store.MaxFenceTargets || decoder.Decode(&value) != nil {
			return workloadfence.ErrInvalid
		}
		*l = append(*l, value)
	}
	if tok, err := decoder.Token(); err != nil || tok != json.Delim(']') || len(*l) == 0 {
		return workloadfence.ErrInvalid
	}
	return nil
}

// jsonFields keeps exact property names and the presence of zero-valued fields.
// Each object decoder supplies a closed field set and rejects null.
type jsonFields map[string]json.RawMessage

func decodeObject(raw []byte, limit int) jsonFields {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := decoder.Token(); err != nil || tok != json.Delim('{') {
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
	if tok, err := decoder.Token(); err != nil || tok != json.Delim('}') {
		return nil
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil
	}
	return fields
}

func (f jsonFields) decode(name string, dest any) bool {
	raw, present := f[name]
	return present && json.Unmarshal(raw, dest) == nil
}
