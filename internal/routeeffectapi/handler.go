// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package routeeffectapi обслуживает частный канал управления одним маршрутом.
package routeeffectapi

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
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	Path = "/v1/control"

	// В предел входит полный барьер из 256 подписей по 4 КиБ с метаданными.
	maxBodyBytes   = 2 << 20
	defaultTimeout = 2 * time.Second
)

// Config связывает точный URI клиента с контроллером и одним маршрутом.
type Config struct {
	Scope        routeledger.Scope
	ControllerID string
	PeerURI      string
	Timeout      time.Duration
	Rollout      bool
}

// Owner проверяет актуальные полномочия контроллера для установленного маршрута.
type Owner interface {
	Close(context.Context, routeledger.Fence) (routeledger.FenceState, error)
	MeasureClosed(context.Context, routeledger.Fence) (routeledger.ClosedFence, error)
	AttestClosed(context.Context, routeledger.Fence, time.Time) (fenceproof.Proof, error)
	Open(context.Context, routeledger.Fence, routeledger.BarrierSubmission) (routeledger.FenceState, error)
	ReadOpen(context.Context, routeledger.Fence) (routeledger.FenceState, error)
	Withdraw(ctx context.Context, fence routeledger.Fence, removedAtRevision, expectedVersion int64, commandID string) (int64, error)
	ChangeVerifiedPool(context.Context, routeledger.Fence, routeledger.VerifiedPoolCommand) (int64, error)
}

var _ Owner = (*routeledger.FenceOwner)(nil)

type handler struct {
	scope   ownercontrol.Scope
	config  Config
	owner   Owner
	rollout rolloutOwner
}

// New создаёт обработчик для отдельного TLS-сервера с RequireAndVerifyClientCert
// и ограничениями времени чтения заголовков, тела запроса и записи ответа.
func New(config Config, owner Owner) (http.Handler, error) {
	if owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) ||
		!config.Scope.Valid() || !jwsv1.ValidID(config.ControllerID) || !ownerhttp.ValidPeerURI(config.PeerURI) ||
		config.Timeout < 0 {
		return nil, routeledger.ErrInvalid
	}
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	h := &handler{config: config, owner: owner, scope: ownercontrol.Scope{InstallationID: config.Scope.InstallationID,
		ControllerID: config.ControllerID, Address: fenceproof.Address(config.Scope.Address),
		Target: store.FenceTarget{Kind: "routes", TargetID: config.Scope.TargetID}}}
	if config.Rollout {
		var ok bool
		h.rollout, ok = owner.(rolloutOwner)
		if !ok {
			return nil, routeledger.ErrInvalid
		}
	}
	return h, nil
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
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.Fragment != "" ||
		r.URL.User != nil || len(r.Header.Values("Authorization")) != 0 ||
		len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		fail(w, routeledger.ErrInvalid)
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
		http.Error(w, "forbidden", http.StatusForbidden)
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
		return request{}, routeledger.ErrInvalid
	}
	if len(r.Trailer) != 0 {
		return request{}, routeledger.ErrInvalid
	}
	if scoped {
		body, err = ownercontrol.Unwrap(body, scope)
		if err != nil {
			return request{}, err
		}
	}
	request, err := decodeRequest(body)
	if err == nil && !scoped && (request.action == enableRolloutChecked || request.action == resolvePublishPool || request.action == resolvePriorPublishPool) {
		return request, routeledger.ErrInvalid
	}
	return request, err
}

func fail(w http.ResponseWriter, err error) {
	var limit *http.MaxBytesError
	switch {
	case errors.As(err, &limit):
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
	case errors.Is(err, ownercontrol.ErrInvalid), errors.Is(err, routeledger.ErrInvalid):
		http.Error(w, "invalid route effect request", http.StatusBadRequest)
	case errors.Is(err, ownercontrol.ErrScope):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, routeledger.ErrStale):
		http.Error(w, "stale route effect state", http.StatusConflict)
	case errors.Is(err, routeledger.ErrConflict), errors.Is(err, routeledger.ErrDrainRequired):
		http.Error(w, "route effect command conflict", http.StatusConflict)
	default:
		http.Error(w, "route effect unavailable", http.StatusServiceUnavailable)
	}
}

func (h *handler) dispatch(ctx context.Context, r request) (response, error) {
	reply := response{Version: version, Action: r.action}
	fence := r.pair.fence(h.config.ControllerID)
	var err error
	switch r.action {
	case closeGate, openGate, readOpen:
		var actual routeledger.FenceState
		switch r.action {
		case closeGate:
			actual, err = h.owner.Close(ctx, fence)
		case openGate:
			actual, err = h.owner.Open(ctx, fence, routeledger.BarrierSubmission{ObservedAt: r.observedAt, Proofs: r.proofs})
		case readOpen:
			actual, err = h.owner.ReadOpen(ctx, fence)
		}
		if err == nil {
			reply.Gate, err = gateResult(fence, actual, r.action != closeGate)
		}
	case measureClosed:
		var measured routeledger.ClosedFence
		measured, err = h.owner.MeasureClosed(ctx, fence)
		if err == nil {
			reply.Measurement, err = measurementResult(fence, measured)
		}
	case attestClosed:
		var proof fenceproof.Proof
		proof, err = h.owner.AttestClosed(ctx, fence, r.observedAt)
		if err == nil {
			reply.Proof, err = proofResult(h.config.Scope, proof)
		}
	case withdraw, publishPool, restorePool:
		var edgeVersion int64
		if r.action == withdraw {
			edgeVersion, err = h.owner.Withdraw(ctx, fence, int64(r.removedAtRevision), int64(r.expectedEdgeVersion), r.commandID)
		} else {
			edgeVersion, err = h.owner.ChangeVerifiedPool(ctx, fence, routeledger.VerifiedPoolCommand{
				Selection:           routeledger.PoolSelection{InstanceIDs: r.instanceIDs, ObservedAt: r.observedAt},
				RemovedAtRevision:   int64(r.removedAtRevision),
				ExpectedEdgeVersion: int64(r.expectedEdgeVersion),
				CommandID:           r.commandID,
			})
		}
		if err == nil {
			if edgeVersion <= 0 || edgeVersion-1 != int64(r.expectedEdgeVersion) {
				return response{}, routeledger.ErrUnavailable
			}
			reply.EdgeVersion = decimal(edgeVersion)
		}
	case enableRollout, enableRolloutChecked, readRollout, readSlot, reserveSlot, settleSlot, resolvePublishPool, resolvePriorPublishPool:
		return h.dispatchRollout(ctx, fence, r, reply)
	default:
		return response{}, routeledger.ErrInvalid
	}
	return reply, err
}
