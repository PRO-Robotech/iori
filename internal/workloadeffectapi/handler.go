// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloadeffectapi serves the management contour of one installed
// workload effect owner on a dedicated, mutually authenticated listener.
package workloadeffectapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	Path = "/v1/control"

	maxBodyBytes   = 4 << 20
	defaultTimeout = 2 * time.Second
)

// Config binds a verified client URI to one controller and workload component.
type Config struct {
	ControllerID string
	PeerURI      string
	ComponentID  string
	Timeout      time.Duration
	// LocalPlanTimeout bounds the complete preview or execution of a locally
	// approved plan. All external calls retain their own shorter timeouts.
	LocalPlanTimeout time.Duration
}

type Owner interface {
	Key() workloadfence.Key
	Current(context.Context) (workloadfence.Progress, error)
	Prepare(context.Context, int64, workloadfence.Pair, string) (workloadfence.Snapshot, error)
	AdvanceGate(context.Context, string, workloadfence.Pair) (workloadfence.Snapshot, error)
	Observe(context.Context, workloadfence.Pair) (workloadfence.Observation, error)
	ObserveRetirement(context.Context, workloadfence.WorkRequest) (workloadfence.RetirementObservation, error)
	AttestInstalled(context.Context, workloadfence.Pair, string, time.Time) (fenceproof.Proof, error)
	BeginOpen(context.Context, int64, string, workloadfence.BarrierSubmission) (workloadfence.Snapshot, error)
	Execute(context.Context, workloadfence.WorkRequest) (workloadfence.Command, error)
	RecoverExisting(context.Context, workloadfence.WorkRequest) (*workloadfence.Command, error)
}

// Previewer checks the current assignment and resolves the approved change.
type Previewer interface {
	AuthorizeGate(context.Context, workloadfence.GateAction, workloadfence.Key, workloadfence.Pair, string) error
	LoadChange(context.Context, workloadfence.Key, workloadfence.WorkRequest) (workloadfence.WorkloadChange, error)
}

type handler struct {
	scope    ownercontrol.Scope
	config   Config
	key      workloadfence.Key
	owner    Owner
	renderer Previewer
}

// New creates the private handler. The dedicated TLS listener must require and
// verify client certificates and bound its header, read, and write timeouts.
func New(config Config, owner Owner, renderer Previewer) (http.Handler, error) {
	if !ownerhttp.ValidPeerURI(config.PeerURI) || config.LocalPlanTimeout != 0 || nilPort(owner) || nilPort(renderer) {
		return nil, workloadfence.ErrInvalid
	}
	h, err := newHandler(config, owner.Key())
	if err != nil {
		return nil, err
	}
	h.owner, h.renderer = owner, renderer
	return h, nil
}

func newHandler(config Config, key workloadfence.Key) (*handler, error) {
	if !identityPattern.MatchString(config.ControllerID) || !componentPattern.MatchString(config.ComponentID) || config.Timeout < 0 {
		return nil, workloadfence.ErrInvalid
	}
	for _, part := range []string{key.InstallationID, key.OwnerID, key.TargetID, key.Address.AccountID,
		key.Address.ProjectID, key.Address.ApplicationID, key.Address.EnvironmentID} {
		if !identityPattern.MatchString(part) {
			return nil, workloadfence.ErrInvalid
		}
	}
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	return &handler{config: config, key: key, scope: ownercontrol.Scope{
		InstallationID: key.InstallationID, ControllerID: config.ControllerID, Address: fenceproof.Address(key.Address),
		Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}}}, nil
}

func nilPort(port any) bool {
	return port == nil || (reflect.ValueOf(port).Kind() == reflect.Pointer && reflect.ValueOf(port).IsNil())
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	path := r.URL.EscapedPath()
	scoped := path == ownercontrol.Path
	if (path != Path && !scoped) || r.URL.Opaque != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authenticated(r) {
		fail(w, workloadfence.ErrDenied)
		return
	}
	if (scoped && (r.URL.IsAbs() || r.URL.Host != "")) || r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.Fragment != "" || r.URL.User != nil ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		fail(w, workloadfence.ErrInvalid)
		return
	}
	if !jsonRequest(r.Header.Values("Content-Type")) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.config.Timeout)
	defer cancel()
	if ctx.Err() != nil {
		fail(w, ctx.Err())
		return
	}
	if r.ContentLength > maxBodyBytes {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		var limit *http.MaxBytesError
		switch {
		case ctx.Err() != nil:
			fail(w, ctx.Err())
		case errors.As(err, &limit):
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		default:
			fail(w, workloadfence.ErrInvalid)
		}
		return
	}
	if scoped {
		body, err = ownercontrol.Unwrap(body, h.scope)
		if err != nil {
			fail(w, err)
			return
		}
	}
	request, err := decodeRequest(body)
	if err != nil || len(r.Trailer) != 0 || (!scoped && request.componentID != "") {
		fail(w, workloadfence.ErrInvalid)
		return
	}
	if !h.authenticated(r) || (request.componentID != "" && request.componentID != h.config.ComponentID) {
		fail(w, workloadfence.ErrDenied)
		return
	}
	if ctx.Err() != nil {
		fail(w, ctx.Err())
		return
	}
	reply, err := h.dispatch(ctx, request)
	if ctx.Err() != nil {
		fail(w, ctx.Err())
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	var payload []byte
	if scoped {
		payload, err = ownercontrol.Wrap(h.scope, reply)
	} else {
		payload, err = json.Marshal(reply)
	}
	if err != nil {
		fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(payload)
}

func (h *handler) authenticated(r *http.Request) bool {
	return r.TLS != nil && ownerhttp.PeerValidAt(*r.TLS, time.Now()) &&
		ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], h.config.PeerURI)
}

func jsonRequest(headers []string) bool {
	if len(headers) != 1 {
		return false
	}
	mimetype, params, err := mime.ParseMediaType(headers[0])
	return err == nil && mimetype == "application/json" &&
		(len(params) == 0 || (len(params) == 1 && strings.EqualFold(params["charset"], "utf-8")))
}

func fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ownercontrol.ErrInvalid), errors.Is(err, workloadfence.ErrInvalid):
		http.Error(w, "invalid workload effect request", http.StatusBadRequest)
	case errors.Is(err, ownercontrol.ErrScope), errors.Is(err, workloadfence.ErrDenied):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, workloadfence.ErrStale):
		http.Error(w, "stale workload effect state", http.StatusConflict)
	case errors.Is(err, workloadfence.ErrConflict):
		http.Error(w, "workload effect command conflict", http.StatusConflict)
	default:
		http.Error(w, "workload effect unavailable", http.StatusServiceUnavailable)
	}
}

func (h *handler) dispatch(ctx context.Context, r request) (response, error) {
	reply := response{Version: version, Action: r.action}
	if r.componentID != "" {
		reply.ComponentID, reply.Pair = h.config.ComponentID, &r.pair
	}
	pair, controller := r.pair.domain(), h.config.ControllerID
	if r.action == "current" || r.action == "measure" {
		if err := h.renderer.AuthorizeGate(ctx, workloadfence.PrepareGate, h.key, pair, controller); err != nil {
			return response{}, err
		}
		if ctx.Err() != nil {
			return response{}, ctx.Err()
		}
	}
	var err error
	switch r.action {
	case "current":
		reply.Progress, err = currentProgress(h.owner.Current(ctx))
	case "read-slot":
		reader, ok := h.owner.(interface {
			ReadSlotIdentity(context.Context, workloadfence.Pair, string) (workloadfence.Object, error)
		})
		if !ok {
			return response{}, workloadfence.ErrUnavailable
		}
		object, readErr := reader.ReadSlotIdentity(ctx, pair, controller)
		if readErr != nil {
			return response{}, readErr
		}
		identity := ownercontrol.WorkloadSlotIdentity(object)
		reply.Slot = &identity
	case "prepare":
		reply.Progress, err = snapshotProgress(h.owner.Prepare(ctx, int64(r.sequence), pair, controller))
	case "advance":
		reply.Progress, err = snapshotProgress(h.owner.AdvanceGate(ctx, controller, pair))
	case "measure":
		reply.Measurement, err = measurement(h.owner.Observe(ctx, pair))
	case "attest":
		var proof fenceproof.Proof
		proof, err = h.owner.AttestInstalled(ctx, pair, controller, r.observedAt.Time)
		if err == nil {
			reply.Proof, err = workloadProof(h.key, proof)
		}
	case "open":
		reply.Progress, err = snapshotProgress(h.owner.BeginOpen(ctx, int64(r.sequence), controller, r.barrier()))
	case "preview", "execute", "recover", "preview-retirement", "retire", "measure-retirement", "preview-deactivation", "deactivate":
		work := workloadfence.WorkRequest{ID: r.commandID, ControllerIdentity: controller, ComponentID: h.config.ComponentID,
			Pair: pair, ChangeDigest: r.changeDigest, Retire: r.isRetirement(), Deactivate: r.isDeactivation()}
		switch r.action {
		case "preview", "preview-retirement", "preview-deactivation":
			change, loadErr := h.renderer.LoadChange(ctx, h.key, work)
			if loadErr == nil && (change.Retire != work.Retire || change.Deactivate != work.Deactivate) {
				return response{}, workloadfence.ErrUnavailable
			}
			reply.ChangeDigest, err = preview(change, loadErr)
		case "measure-retirement":
			reply.Retirement, err = retirement(h.owner.ObserveRetirement(ctx, work))
		case "recover":
			var result *workloadfence.Command
			result, err = h.owner.RecoverExisting(ctx, work)
			if err == nil {
				reply.Recovery, err = recoveryStatus(work, result)
			}
		default:
			var result workloadfence.Command
			result, err = h.owner.Execute(ctx, work)
			if err == nil && r.componentID != "" &&
				(result.Pair != work.Pair || result.ComponentID != work.ComponentID || result.ControllerIdentity != work.ControllerIdentity) {
				return response{}, workloadfence.ErrUnavailable
			}
			if err == nil {
				reply.Command, err = commandStatus(work, result)
			}
		}
	}
	return reply, err
}

type response struct {
	Version      int                                `json:"version"`
	Action       string                             `json:"action"`
	ComponentID  string                             `json:"componentId,omitempty"`
	Pair         *pairWire                          `json:"pair,omitempty"`
	Progress     *progressWire                      `json:"progress,omitempty"`
	Measurement  *measurementWire                   `json:"measurement,omitempty"`
	Proof        *proofWire                         `json:"proof,omitempty"`
	ChangeDigest string                             `json:"changeDigest,omitempty"`
	Command      *commandWire                       `json:"command,omitempty"`
	Recovery     *recoveryWire                      `json:"recovery,omitempty"`
	Retirement   *retirementWire                    `json:"retirement,omitempty"`
	Slot         *ownercontrol.WorkloadSlotIdentity `json:"slot,omitempty"`
}

type retirementWire struct {
	CommandID                 string   `json:"commandId"`
	RetiredAt                 pairWire `json:"retiredAt"`
	DeploymentResourceVersion string   `json:"deploymentResourceVersion"`
	MeasuredAt                string   `json:"measuredAt"`
	ReadAt                    string   `json:"readAt"`
}

func retirement(value workloadfence.RetirementObservation, err error) (*retirementWire, error) {
	if err != nil {
		return nil, err
	}
	pair := value.RetiredAt
	if !identityPattern.MatchString(value.CommandID) || pair.Generation <= 0 || pair.Revision <= 0 ||
		!digestPattern.MatchString(pair.TargetsDigest) || value.ResourceVersion == "" || len(value.ResourceVersion) > 128 ||
		value.MeasuredAt.IsZero() || value.ReadAt.Before(value.MeasuredAt) || value.ReadAt.UTC().Year() > 9999 {
		return nil, workloadfence.ErrUnavailable
	}
	return &retirementWire{CommandID: value.CommandID, RetiredAt: pairWire{Generation: decimal(pair.Generation),
		Revision: decimal(pair.Revision), TargetsDigest: pair.TargetsDigest}, DeploymentResourceVersion: value.ResourceVersion,
		MeasuredAt: value.MeasuredAt.UTC().Format(timeLayout), ReadAt: value.ReadAt.UTC().Format(timeLayout)}, nil
}

type progressWire struct {
	Sequence decimal                  `json:"sequence"`
	State    workloadfence.FenceState `json:"state,omitempty"`
	Pair     *pairWire                `json:"pair,omitempty"`
}

func currentProgress(progress workloadfence.Progress, err error) (*progressWire, error) {
	if err != nil {
		return nil, err
	}
	if progress == (workloadfence.Progress{}) {
		return &progressWire{}, nil
	}
	switch progress.State {
	case workloadfence.Closing, workloadfence.Installed, workloadfence.Opening, workloadfence.Open:
	default:
		return nil, workloadfence.ErrUnavailable
	}
	pair := progress.Pair
	if progress.Sequence <= 0 || pair.Generation <= 0 || pair.Revision < 0 || !digestPattern.MatchString(pair.TargetsDigest) {
		return nil, workloadfence.ErrUnavailable
	}
	return &progressWire{Sequence: decimal(progress.Sequence), State: progress.State,
		Pair: &pairWire{Generation: decimal(pair.Generation), Revision: decimal(pair.Revision), TargetsDigest: pair.TargetsDigest}}, nil
}

func snapshotProgress(snapshot workloadfence.Snapshot, err error) (*progressWire, error) {
	if err != nil {
		return nil, err
	}
	if snapshot.Fence == nil {
		return nil, workloadfence.ErrUnavailable
	}
	fence := snapshot.Fence
	return currentProgress(workloadfence.Progress{Sequence: fence.Sequence, State: fence.State, Pair: fence.Pair}, nil)
}

type measurementWire struct {
	State           workloadfence.FenceState `json:"state"`
	InventoryDigest string                   `json:"inventoryDigest"`
	SnapshotID      string                   `json:"snapshotId"`
	InstalledAt     string                   `json:"installedAt"`
	MeasuredAt      string                   `json:"measuredAt"`
	ReadAt          string                   `json:"readAt"`
}

func measurement(value workloadfence.Observation, err error) (*measurementWire, error) {
	if err != nil {
		return nil, err
	}
	if (value.State != workloadfence.Installed && value.State != workloadfence.Open) ||
		!digestPattern.MatchString(value.InventoryDigest) || !identityPattern.MatchString(value.SnapshotID) ||
		value.InstalledAt.IsZero() || value.InstalledAt.Before(time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)) ||
		value.MeasuredAt.Before(value.InstalledAt) || value.ReadAt.Before(value.MeasuredAt) || value.ReadAt.UTC().Year() > 9999 {
		return nil, workloadfence.ErrUnavailable
	}
	return &measurementWire{State: value.State, InventoryDigest: value.InventoryDigest, SnapshotID: value.SnapshotID,
		InstalledAt: value.InstalledAt.UTC().Format(timeLayout), MeasuredAt: value.MeasuredAt.UTC().Format(timeLayout),
		ReadAt: value.ReadAt.UTC().Format(timeLayout)}, nil
}

func workloadProof(key workloadfence.Key, value fenceproof.Proof) (*proofWire, error) {
	if value.Target != (store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}) ||
		value.Mechanism != "fenced_at_owner" || !identityPattern.MatchString(value.EvidenceRef) ||
		len(value.Attestation) > fenceproof.MaxAttestationBytes || !attestationPattern.MatchString(value.Attestation) {
		return nil, workloadfence.ErrUnavailable
	}
	return &proofWire{Target: targetWire(value.Target), Mechanism: value.Mechanism,
		EvidenceRef: value.EvidenceRef, Attestation: value.Attestation}, nil
}

func preview(value workloadfence.WorkloadChange, err error) (string, error) {
	if err != nil {
		return "", err
	}
	_, digest, err := workloadfence.NormalizeChange(value)
	if err != nil {
		return "", workloadfence.ErrUnavailable
	}
	return digest, nil
}

type commandWire struct {
	ID           string                     `json:"commandId"`
	ChangeDigest string                     `json:"changeDigest"`
	State        workloadfence.CommandState `json:"state"`
}

type recoveryWire struct {
	Found   bool         `json:"found"`
	Command *commandWire `json:"command,omitempty"`
}

func recoveryStatus(work workloadfence.WorkRequest, command *workloadfence.Command) (*recoveryWire, error) {
	if command == nil {
		return &recoveryWire{}, nil
	}
	if command.Pair != work.Pair || command.ComponentID != work.ComponentID || command.ControllerIdentity != work.ControllerIdentity ||
		(command.State != workloadfence.Committed && command.State != workloadfence.Stopped) {
		return nil, workloadfence.ErrUnavailable
	}
	status, err := commandStatus(work, *command)
	if err != nil {
		return nil, err
	}
	return &recoveryWire{Found: true, Command: status}, nil
}

func commandStatus(work workloadfence.WorkRequest, command workloadfence.Command) (*commandWire, error) {
	if command.ID != work.ID || command.ChangeDigest != work.ChangeDigest {
		return nil, workloadfence.ErrUnavailable
	}
	switch command.State {
	case workloadfence.Reserved, workloadfence.Committed, workloadfence.Stopped:
		return &commandWire{ID: command.ID, ChangeDigest: command.ChangeDigest, State: command.State}, nil
	default:
		return nil, workloadfence.ErrUnavailable
	}
}
