// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package jobeffectapi обслуживает частный канал управления одним владельцем Job.
package jobeffectapi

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
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	Path = "/v1/control"

	// Даже полный набор из 256 доказательств по 4 КиБ с метаданными входит в предел.
	maxBodyBytes   = 2 << 20
	defaultTimeout = 2 * time.Second
)

// Config связывает точный URI клиента с контроллером, установленной областью и ключом подписи.
type Config struct {
	Scope        jobledger.Scope
	ControllerID string
	PeerURI      string
	Signer       *fenceproof.Signer
	Timeout      time.Duration
}

// Owner проверяет актуальные полномочия контроллера и выполняет операции журнала.
type Owner interface {
	Close(context.Context, jobledger.Gate) (jobledger.Gate, error)
	Pending(context.Context, jobledger.Gate) ([]jobledger.Entry, error)
	Seal(context.Context, jobledger.Gate, jobledger.Key) (jobledger.Entry, error)
	Start(context.Context, jobledger.Gate, jobledger.Key, string) (jobledger.Entry, error)
	Settle(context.Context, jobledger.Gate, jobledger.Key) (jobledger.OutcomeRecord, error)
	MeasureClosed(context.Context, jobledger.Gate) (jobledger.ClosedFence, error)
	AttestClosed(context.Context, jobledger.Gate, time.Time, *fenceproof.Signer) (fenceproof.Proof, error)
	Open(context.Context, jobledger.Gate, jobledger.BarrierSubmission) (jobledger.Gate, error)
	ReadOpen(context.Context, jobledger.Gate) (jobledger.Gate, error)
}

var _ Owner = (*jobledger.Owner)(nil)

type handler struct {
	scope         ownercontrol.Scope
	config        Config
	owner         Owner
	startDeadline func(jobledger.Gate, jobledger.Key, string) (time.Time, error)
}

// New создаёт обработчик для выделенного TLS-сервера с RequireAndVerifyClientCert
// и ограничениями времени чтения заголовков, тела запроса и записи ответа.
func New(config Config, owner Owner) (http.Handler, error) {
	if !ownerhttp.ValidPeerURI(config.PeerURI) {
		return nil, jobledger.ErrInvalid
	}
	return buildHandler(config, owner)
}

func buildHandler(config Config, owner Owner) (*handler, error) {
	scope := config.Scope
	if owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) ||
		config.Signer == nil || config.Timeout < 0 || !namePattern.MatchString(scope.Address.AccountID) {
		return nil, jobledger.ErrInvalid
	}
	for _, id := range []string{config.ControllerID, scope.InstallationID, scope.OwnerID, scope.TargetID,
		scope.Address.ProjectID, scope.Address.ApplicationID, scope.Address.EnvironmentID} {
		if !jwsv1.ValidID(id) {
			return nil, jobledger.ErrInvalid
		}
	}
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	return &handler{config: config, owner: owner, scope: ownercontrol.Scope{InstallationID: scope.InstallationID,
		ControllerID: config.ControllerID, Address: fenceproof.Address(scope.Address),
		Target: store.FenceTarget{Kind: "jobs", TargetID: scope.TargetID}}}, nil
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
		fail(w, jobledger.ErrDenied)
		return
	}
	if (scoped && (r.URL.IsAbs() || r.URL.Host != "")) || r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.Fragment != "" || r.URL.User != nil ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		fail(w, jobledger.ErrInvalid)
		return
	}
	if !jsonRequest(r.Header.Values("Content-Type")) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.config.Timeout)
	defer cancel()
	request, err := readRequest(ctx, w, r, h.scope, scoped)
	if err != nil {
		fail(w, err)
		return
	}
	if !h.authenticated(r) {
		fail(w, jobledger.ErrDenied)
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
	mediaType, params, err := mime.ParseMediaType(headers[0])
	return err == nil && mediaType == "application/json" &&
		(len(params) == 0 || (len(params) == 1 && strings.EqualFold(params["charset"], "utf-8")))
}

func readRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, scope ownercontrol.Scope, scoped bool) (request, error) {
	if ctx.Err() != nil {
		return request{}, ctx.Err()
	}
	if r.ContentLength > maxBodyBytes {
		return request{}, &http.MaxBytesError{Limit: maxBodyBytes}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if ctx.Err() != nil {
		return request{}, ctx.Err()
	}
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			return request{}, limit
		}
		return request{}, jobledger.ErrInvalid
	}
	if len(r.Trailer) != 0 {
		return request{}, jobledger.ErrInvalid
	}
	if scoped {
		body, err = ownercontrol.Unwrap(body, scope)
		if err != nil {
			return request{}, err
		}
	}
	return decodeRequest(body)
}

func fail(w http.ResponseWriter, err error) {
	var limit *http.MaxBytesError
	switch {
	case errors.As(err, &limit):
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
	case errors.Is(err, ownercontrol.ErrInvalid), errors.Is(err, jobledger.ErrInvalid):
		http.Error(w, "invalid job effect request", http.StatusBadRequest)
	case errors.Is(err, ownercontrol.ErrScope), errors.Is(err, jobledger.ErrDenied):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, jobledger.ErrStale):
		http.Error(w, "stale job effect state", http.StatusConflict)
	case errors.Is(err, jobledger.ErrConflict):
		http.Error(w, "job effect command conflict", http.StatusConflict)
	case errors.Is(err, jobledger.ErrOutcomePending):
		http.Error(w, "job outcome pending", http.StatusConflict)
	default:
		http.Error(w, "job effect unavailable", http.StatusServiceUnavailable)
	}
}

func (h *handler) dispatch(ctx context.Context, r request) (response, error) {
	reply := response{Version: version, Action: r.action}
	gate := jobledger.Gate{Scope: h.config.Scope, Pair: r.pair.domain(),
		ControllerID: h.config.ControllerID, Open: r.action == start || (r.action == settle && r.open)}
	key := jobledger.Key{InstallationID: gate.Scope.InstallationID, Address: gate.Scope.Address,
		ComponentID: r.componentID, RunKey: r.runKey}
	var err error
	switch r.action {
	case closeGate, openGate, readOpen:
		var actual jobledger.Gate
		switch r.action {
		case closeGate:
			actual, err = h.owner.Close(ctx, gate)
		case openGate:
			actual, err = h.owner.Open(ctx, gate, jobledger.BarrierSubmission{
				ObservedAt: r.observedAt, Proofs: r.proofs,
			})
		case readOpen:
			actual, err = h.owner.ReadOpen(ctx, gate)
		}
		if err == nil {
			reply.Gate, err = gateResult(gate, actual, r.action != closeGate)
		}
	case pending:
		var entries []jobledger.Entry
		entries, err = h.owner.Pending(ctx, gate)
		if err == nil {
			reply.Pending, err = pendingResult(gate.Scope, entries)
		}
	case seal, start:
		var entry jobledger.Entry
		if r.action == seal {
			entry, err = h.owner.Seal(ctx, gate, key)
		} else {
			if h.startDeadline != nil {
				deadline, err := h.startDeadline(gate, key, r.definitionDigest)
				if err != nil {
					return response{}, err
				}
				if !time.Now().Before(deadline) {
					return response{}, jobledger.ErrStale
				}
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, deadline)
				defer cancel()
			}
			entry, err = h.owner.Start(ctx, gate, key, r.definitionDigest)
		}
		if err == nil {
			if ctx.Err() != nil {
				return response{}, jobledger.ErrUnavailable
			}
			if entry.Ticket.Key != key || entry.State == jobledger.Reserved ||
				(r.action == start && entry.Ticket.DefinitionDigest != r.definitionDigest) {
				return response{}, jobledger.ErrUnavailable
			}
			reply.Entry, err = entryResult(gate.Scope, entry)
		}
	case settle:
		var record jobledger.OutcomeRecord
		record, err = h.owner.Settle(ctx, gate, key)
		if err == nil {
			reply.Outcome, err = outcomeResult(gate, key, record)
		}
	case measureClosed:
		var measured jobledger.ClosedFence
		measured, err = h.owner.MeasureClosed(ctx, gate)
		if err == nil {
			reply.Measurement, err = measurementResult(gate, measured)
		}
	case attestClosed:
		var proof fenceproof.Proof
		proof, err = h.owner.AttestClosed(ctx, gate, r.observedAt, h.config.Signer)
		if err == nil {
			reply.Proof, err = proofResult(gate.Scope, proof)
		}
	}
	return reply, err
}
