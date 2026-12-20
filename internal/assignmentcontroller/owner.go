// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const ownerTimeLayout = "2006-01-02T15:04:05.000000000Z"

var (
	errOwnerResponse = errors.New("invalid protected owner response")
	digestPattern    = regexp.MustCompile("^sha256:[a-f0-9]{64}$")
	evidencePattern  = regexp.MustCompile("^fence-[a-f0-9]{64}$")
	componentPattern = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
)

type OwnerTransport interface {
	PostStatus(context.Context, []byte) ([]byte, int, error)
}

// Owner binds a protected control endpoint to its exact enrolled target.
type Owner struct {
	ownercontrol.Scope
	Transport OwnerTransport
	// OrdinaryWorkloadComponentID enables ordinary effects and recovery for this installed component.
	OrdinaryWorkloadComponentID string
	// PrepareOrdinaryWorkloadPlan provides the installed owner an explicit
	// approval step before the first preview for an accepted workload pair.
	PrepareOrdinaryWorkloadPlan func(context.Context, *ioriv1.ControllerTarget) error
	// JobComponentID enables start and settlement for this exact installed Job component.
	JobComponentID string
	// PrepareJobPlan publishes the exact protected plan before the owner starts its run.
	PrepareJobPlan func(context.Context, *ioriv1.ControllerTarget) error
}

type pair struct {
	Generation int64  `json:"assignmentGeneration,string"`
	Revision   int64  `json:"specRevision,string"`
	Digest     string `json:"protectedTargetsDigest"`
}

func (p pair) valid() bool {
	return p.Generation > 0 && p.Revision >= 0 && digestPattern.MatchString(p.Digest)
}

func (p pair) advances(old pair) bool {
	return p != old && p.Generation >= old.Generation && p.Revision >= old.Revision &&
		(p.Generation != old.Generation || p.Digest == old.Digest)
}

type proof struct {
	Target      store.FenceTarget `json:"target"`
	Mechanism   string            `json:"mechanism"`
	EvidenceRef string            `json:"evidenceRef"`
	Attestation string            `json:"attestation"`
}

func (p proof) domain() fenceproof.Proof { return fenceproof.Proof(p) }

type ownerRequest struct {
	Version          int                   `json:"version"`
	Action           string                `json:"action"`
	Pair             *pair                 `json:"pair,omitempty"`
	ExpectedSequence *int64                `json:"expectedSequence,string,omitempty"`
	ObservedAt       string                `json:"observedAt,omitempty"`
	Targets          []store.FenceTarget   `json:"targets,omitempty"`
	Proofs           []proof               `json:"proofs,omitempty"`
	ComponentID      string                `json:"componentId,omitempty"`
	CommandID        string                `json:"commandId,omitempty"`
	ChangeDigest     string                `json:"changeDigest,omitempty"`
	RunKey           string                `json:"runKey,omitempty"`
	DefinitionDigest string                `json:"definitionDigest,omitempty"`
	Open             *bool                 `json:"open,omitempty"`
	TargetID         string                `json:"targetId,omitempty"`
	PreviousEpoch    *int64                `json:"previousEpoch,string,omitempty"`
	Epoch            int64                 `json:"epoch,string,omitempty"`
	ExpectedEdge     int64                 `json:"expectedEdgeVersion,string,omitempty"`
	InstanceIDs      []string              `json:"instanceIds,omitempty"`
	RouteID          string                `json:"routeId,omitempty"`
	RouteVersion     string                `json:"routeVersion,omitempty"`
	Slots            []RoutedBootstrapSlot `json:"slots,omitempty"`
	IntentDigest     string                `json:"intentDigest,omitempty"`
	PriorFence       *routedPriorPoolFence `json:"priorFence,omitempty"`
}

func action(name string, p pair) ownerRequest {
	return ownerRequest{Version: 1, Action: name, Pair: &p}
}

func ownerCall[T any](ctx context.Context, owner Owner, request ownerRequest, field string) (T, error) {
	var reply T
	fields, err := owner.call(ctx, request)
	if err != nil {
		return reply, err
	}
	if !ownerReplyScope(fields, owner, request) || !jwsv1.DecodeCanonical(fields[field], &reply) {
		return reply, owner.replyError(request, errOwnerResponse)
	}
	return reply, nil
}

func (o Owner) call(ctx context.Context, request ownerRequest) (map[string]json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	body, err := ownercontrol.Wrap(o.Scope, request)
	if err != nil {
		return nil, err
	}
	raw, status, err := o.Transport.PostStatus(ctx, body)
	if err != nil {
		return nil, o.replyError(request, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%s %s: HTTP %d", o.Target.TargetID, request.Action, status)
	}
	payload, err := ownercontrol.Unwrap(raw, o.Scope)
	if err != nil {
		return nil, o.replyError(request, err)
	}
	canonical, err := jcs.Transform(payload)
	if err != nil {
		return nil, errOwnerResponse
	}
	var fields map[string]json.RawMessage
	var version int
	var gotAction string
	if json.Unmarshal(canonical, &fields) != nil ||
		json.Unmarshal(fields["version"], &version) != nil || version != 1 ||
		json.Unmarshal(fields["action"], &gotAction) != nil || gotAction != request.Action {
		return nil, o.replyError(request, errOwnerResponse)
	}
	return fields, nil
}

func (o Owner) replyError(request ownerRequest, err error) error {
	return fmt.Errorf("%s %s: %w", o.Target.TargetID, request.Action, err)
}

func ownerReplyScope(fields map[string]json.RawMessage, owner Owner, request ownerRequest) bool {
	if owner.Target.Kind != "workloads" || request.ComponentID == "" ||
		(request.Action != "preview" && request.Action != "execute" && request.Action != "recover" && request.Action != "read-slot") {
		return len(fields) == 3
	}
	var component string
	var echoedPair pair
	return len(fields) == 5 && request.Pair != nil &&
		jwsv1.DecodeCanonical(fields["componentId"], &component) && component == request.ComponentID &&
		jwsv1.DecodeCanonical(fields["pair"], &echoedPair) && echoedPair == *request.Pair
}

type progress struct {
	Sequence int64  `json:"sequence,string"`
	State    string `json:"state,omitempty"`
	Pair     *pair  `json:"pair,omitempty"`
}

func (p progress) valid() bool {
	if p.Sequence == 0 {
		return p.State == "" && p.Pair == nil
	}
	switch p.State {
	case "closing", "installed", "opening", "open":
		return p.Sequence > 0 && p.Pair != nil && p.Pair.valid()
	default:
		return false
	}
}

func (p progress) forPair(expected pair) bool {
	return p.valid() && p.Pair != nil && *p.Pair == expected
}

func (o Owner) progress(ctx context.Context, request ownerRequest) (progress, error) {
	p, err := ownerCall[progress](ctx, o, request, "progress")
	if err == nil && !p.valid() {
		err = errOwnerResponse
	}
	return p, err
}

func (o Owner) closeWorkload(ctx context.Context, p pair) (int64, error) {
	current, err := o.progress(ctx, action("current", p))
	if err != nil {
		return 0, err
	}
	if current.Pair != nil && !current.forPair(p) && !p.advances(*current.Pair) {
		return 0, errOwnerResponse
	}
	if current.State == "closing" && !current.forPair(p) {
		// The owner permits the current assignment to finish a superseded close.
		// Its reply can only advance the previously read cursor to installed.
		prior := current
		current, err = o.progress(ctx, action("advance", p))
		if err != nil {
			return 0, err
		}
		if !current.forPair(*prior.Pair) || current.State != "installed" || current.Sequence <= prior.Sequence {
			return 0, errOwnerResponse
		}
	}
	if !current.forPair(p) {
		expected := current.Sequence
		request := action("prepare", p)
		request.ExpectedSequence = &expected
		current, err = o.progress(ctx, request)
		if err != nil {
			return 0, err
		}
		if !current.forPair(p) || current.State != "closing" || current.Sequence <= expected {
			return 0, errOwnerResponse
		}
	}
	if current.State == "closing" {
		prior := current.Sequence
		current, err = o.progress(ctx, action("advance", p))
		if err != nil {
			return 0, err
		}
		if !current.forPair(p) || current.Sequence <= prior {
			return 0, errOwnerResponse
		}
	}
	if current.State != "installed" {
		return 0, errOwnerResponse
	}
	return current.Sequence, nil
}

type gate struct {
	Pair              pair  `json:"pair"`
	Open              *bool `json:"open"`
	EdgeVersion       int64 `json:"edgeVersion,string,omitempty"`
	RemovedAtRevision int64 `json:"removedAtRevision,string,omitempty"`
}

func (o Owner) gate(ctx context.Context, request ownerRequest, p pair, open bool) error {
	g, err := ownerCall[gate](ctx, o, request, "gate")
	if err != nil {
		return err
	}
	if g.Pair != p || g.Open == nil || *g.Open != open {
		return errOwnerResponse
	}
	if o.Target.Kind == "routes" {
		if g.EdgeVersion <= 0 || (g.RemovedAtRevision != 0 && (g.RemovedAtRevision < 2 || g.RemovedAtRevision > p.Revision)) {
			return errOwnerResponse
		}
	} else if g.EdgeVersion != 0 || g.RemovedAtRevision != 0 {
		return errOwnerResponse
	}
	return nil
}

type jobEntry struct {
	ComponentID string `json:"componentId"`
	RunKey      string `json:"runKey"`
	State       string `json:"state"`
}

type jobOutcome struct {
	ComponentID          string `json:"componentId"`
	RunKey               string `json:"runKey"`
	RunDefinitionDigest  string `json:"runDefinitionDigest"`
	ExecutionEvidenceRef string `json:"executionEvidenceRef"`
	SourceGeneration     int64  `json:"sourceGeneration,string"`
	SourceRevision       int64  `json:"sourceRevision,string"`
	State                string `json:"state"`
	ImageDigest          string `json:"imageDigest"`
	RuntimeImageDigest   string `json:"runtimeImageDigest"`
	CompletedAt          string `json:"completedAt"`
}

func (o Owner) settleJobs(ctx context.Context, p pair) error {
	entries, err := ownerCall[[]jobEntry](ctx, o, action("pending", p), "pending")
	if err != nil {
		return err
	}
	if entries == nil || len(entries) > 1024 {
		return errOwnerResponse
	}
	type run struct{ component, key string }
	seen := make(map[run]bool, len(entries))
	for _, entry := range entries {
		key := run{entry.ComponentID, entry.RunKey}
		if seen[key] || !componentPattern.MatchString(key.component) || !jwsv1.ValidID(key.key) ||
			(entry.State != "reserved" && entry.State != "created") {
			return errOwnerResponse
		}
		seen[key] = true
	}
	for _, entry := range entries {
		if entry.State == "reserved" {
			request := action("seal", p)
			request.ComponentID, request.RunKey = entry.ComponentID, entry.RunKey
			actual, err := ownerCall[jobEntry](ctx, o, request, "entry")
			if err != nil {
				return err
			}
			if actual.ComponentID != entry.ComponentID || actual.RunKey != entry.RunKey ||
				(actual.State != "fenced" && actual.State != "created") {
				return errOwnerResponse
			}
			if actual.State == "fenced" {
				continue
			}
		}
		closed := false
		request := action("settle", p)
		request.ComponentID, request.RunKey, request.Open = entry.ComponentID, entry.RunKey, &closed
		outcome, err := ownerCall[jobOutcome](ctx, o, request, "outcome")
		if err != nil {
			return err
		}
		if _, valid := outcome.validate(p, entry.ComponentID, entry.RunKey); !valid ||
			(outcome.SourceGeneration == p.Generation && outcome.SourceRevision == p.Revision) {
			return errOwnerResponse
		}
	}
	return nil
}

type checkpoint struct {
	readyAt     time.Time
	measuredAt  time.Time
	evidenceRef string
	sequence    int64
}

type workloadMeasurement struct {
	State           string `json:"state"`
	InventoryDigest string `json:"inventoryDigest"`
	SnapshotID      string `json:"snapshotId"`
	InstalledAt     string `json:"installedAt"`
	MeasuredAt      string `json:"measuredAt"`
	ReadAt          string `json:"readAt"`
}

func (o Owner) measureWorkload(ctx context.Context, p pair, state string) (time.Time, error) {
	m, err := ownerCall[workloadMeasurement](ctx, o, action("measure", p), "measurement")
	if err != nil {
		return time.Time{}, err
	}
	installed, installedOK := parseOwnerTime(m.InstalledAt)
	measured, measuredOK := parseOwnerTime(m.MeasuredAt)
	read, readOK := parseOwnerTime(m.ReadAt)
	if m.State != state || !digestPattern.MatchString(m.InventoryDigest) || !jwsv1.ValidID(m.SnapshotID) ||
		!installedOK || !measuredOK || !readOK || measured.Before(installed) || read.Before(measured) {
		return time.Time{}, errOwnerResponse
	}
	return installed, nil
}

type routeMeasurement struct {
	ClosedAt    string `json:"closedAt"`
	EvidenceRef string `json:"evidenceRef"`
}

type jobMeasurement struct {
	ReadyAt     string `json:"readyAt"`
	MeasuredAt  string `json:"measuredAt"`
	EvidenceRef string `json:"evidenceRef"`
}

func (o Owner) measureJob(ctx context.Context, p pair) (checkpoint, error) {
	m, err := ownerCall[jobMeasurement](ctx, o, action("measure_closed", p), "measurement")
	if err != nil {
		return checkpoint{}, err
	}
	ready, readyOK := parseOwnerTime(m.ReadyAt)
	measured, measuredOK := parseOwnerTime(m.MeasuredAt)
	if !readyOK || !measuredOK || !measured.Equal(measured.Truncate(time.Millisecond)) ||
		ready.Sub(measured) > time.Millisecond || !evidencePattern.MatchString(m.EvidenceRef) {
		return checkpoint{}, errOwnerResponse
	}
	return checkpoint{readyAt: ready, measuredAt: measured, evidenceRef: m.EvidenceRef}, nil
}

func (o Owner) close(ctx context.Context, p pair) (checkpoint, error) {
	switch o.Target.Kind {
	case "workloads":
		sequence, err := o.closeWorkload(ctx, p)
		if err != nil {
			return checkpoint{}, err
		}
		at, err := o.measureWorkload(ctx, p, "installed")
		return checkpoint{readyAt: at, sequence: sequence}, err
	case "routes":
		if err := o.gate(ctx, action("close-gate", p), p, false); err != nil {
			return checkpoint{}, err
		}
		m, err := ownerCall[routeMeasurement](ctx, o, action("measure-closed", p), "measurement")
		if err != nil {
			return checkpoint{}, err
		}
		at, ok := parseOwnerTime(m.ClosedAt)
		if !ok || !evidencePattern.MatchString(m.EvidenceRef) {
			return checkpoint{}, errOwnerResponse
		}
		return checkpoint{readyAt: at, evidenceRef: m.EvidenceRef}, nil
	case "jobs":
		if err := o.gate(ctx, action("close", p), p, false); err != nil {
			return checkpoint{}, err
		}
		if err := o.settleJobs(ctx, p); err != nil {
			return checkpoint{}, err
		}
		return o.measureJob(ctx, p)
	default:
		return checkpoint{}, errOwnerResponse
	}
}

func (o Owner) attest(ctx context.Context, p pair, observed time.Time, closed checkpoint) (proof, error) {
	name := "attest"
	switch o.Target.Kind {
	case "jobs":
		m, err := o.measureJob(ctx, p)
		if err != nil {
			return proof{}, err
		}
		if m.readyAt != closed.readyAt || m.evidenceRef != closed.evidenceRef || m.measuredAt.Before(observed) {
			return proof{}, errOwnerResponse
		}
		name = "attest_closed"
	case "routes":
		name = "attest-closed"
	}
	request := action(name, p)
	request.ObservedAt = observed.Format(ownerTimeLayout)
	evidence, err := ownerCall[proof](ctx, o, request, "proof")
	if err != nil {
		return proof{}, err
	}
	// Native workload measurement exposes a read snapshot ID, not the stable
	// installed checkpoint reference. Its pinned owner's signed attestation
	// supplies that reference. Route and Job expose it in both replies.
	if evidence.Target != o.Target || evidence.Mechanism != "fenced_at_owner" ||
		!evidencePattern.MatchString(evidence.EvidenceRef) ||
		(closed.evidenceRef != "" && evidence.EvidenceRef != closed.evidenceRef) ||
		len(evidence.Attestation) == 0 || len(evidence.Attestation) > fenceproof.MaxAttestationBytes {
		return proof{}, errOwnerResponse
	}
	return evidence, nil
}

func (o Owner) open(ctx context.Context, p pair, sequence int64, observed time.Time, targets []store.FenceTarget, proofs []proof, retry bool) error {
	switch o.Target.Kind {
	case "workloads":
		return o.openWorkload(ctx, p, sequence, observed, targets, proofs, retry)
	case "routes", "jobs":
		openAction, readAction := "open-gate", "read-open"
		if o.Target.Kind == "jobs" {
			openAction, readAction = "open", "read_open"
		}
		if retry && o.gate(ctx, action(readAction, p), p, true) == nil {
			return nil
		}
		request := action(openAction, p)
		request.ObservedAt, request.Proofs = observed.Format(ownerTimeLayout), proofs
		if err := o.gate(ctx, request, p, true); err != nil {
			return err
		}
		return o.gate(ctx, action(readAction, p), p, true)
	default:
		return errOwnerResponse
	}
}

func (o Owner) openWorkload(ctx context.Context, p pair, sequence int64, observed time.Time,
	targets []store.FenceTarget, proofs []proof, retry bool) error {
	current, err := o.progress(ctx, action("current", p))
	if err != nil {
		return err
	}
	if !current.forPair(p) || current.Sequence < sequence {
		return errOwnerResponse
	}
	switch current.State {
	case "installed":
		if current.Sequence != sequence {
			return errOwnerResponse
		}
		// Workload open carries the durable cursor and the complete barrier.
		// That API derives its pair from the exact installed cursor.
		request := ownerRequest{Version: 1, Action: "open", ExpectedSequence: &sequence,
			ObservedAt: observed.Format(ownerTimeLayout), Targets: targets, Proofs: proofs}
		current, err = o.progress(ctx, request)
		if err != nil {
			return err
		}
		if !current.forPair(p) || current.State != "opening" || current.Sequence <= sequence {
			return errOwnerResponse
		}
	case "opening", "open":
		if !retry || current.Sequence <= sequence {
			return errOwnerResponse
		}
	default:
		return errOwnerResponse
	}
	if current.State == "opening" {
		prior := current.Sequence
		current, err = o.progress(ctx, action("advance", p))
		if err != nil {
			return err
		}
		if !current.forPair(p) || current.State != "open" || current.Sequence <= prior {
			return errOwnerResponse
		}
	}
	_, err = o.measureWorkload(ctx, p, "open")
	return err
}

func parseOwnerTime(text string) (time.Time, bool) {
	at, err := time.Parse(ownerTimeLayout, text)
	return at, err == nil && at.Unix() > 0 && at.Format(ownerTimeLayout) == text
}

func (o Owner) readOpen(ctx context.Context, p pair) error {
	switch o.Target.Kind {
	case "workloads":
		_, err := o.measureWorkload(ctx, p, "open")
		return err
	case "routes":
		return o.gate(ctx, action("read-open", p), p, true)
	case "jobs":
		return o.gate(ctx, action("read_open", p), p, true)
	default:
		return errOwnerResponse
	}
}
