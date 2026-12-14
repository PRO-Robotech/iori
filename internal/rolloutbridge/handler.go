// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package rolloutbridge connects rollout owners and independent workload
// observers to read-only rollout ports over authenticated, bounded HTTPS.
package rolloutbridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/routeledger"
)

const (
	PermitPath     = "/v1/rollout/slot-edit:readPermit"
	AppliedPath    = "/v1/rollout/slot-edit:readApplied"
	SettlementPath = "/v1/rollout/slot-edit:confirmSettlement"

	maxBodyBytes   = 4 << 10
	defaultTimeout = 2 * time.Second
)

// PermitReader reads the exact outstanding reservation from the route owner.
type PermitReader interface {
	ReadReservedSlotEdit(ctx context.Context, scope routeledger.Scope, fence routeledger.Fence,
		targetID, commandID, changeDigest string) (routeledger.SlotEdit, error)
}

// AppliedReader reads the confirmed edit from the authority for the installed route.
type AppliedReader interface {
	ReadAppliedSlot(ctx context.Context, fence routeledger.Fence, targetID string) (routeledger.SlotEdit, error)
}

// HandlerConfig binds one endpoint to its installed scope, workload target and client identity.
// Its TLS listener must verify client certificates and bound header, read and
// write time. Timeout bounds the owner operation and defaults to two seconds.
type HandlerConfig struct {
	Scope    routeledger.Scope
	TargetID string
	PeerURI  string
	Timeout  time.Duration
}

// NewPermitHandler serves the route owner's reservation read to a workload owner.
func NewPermitHandler(config HandlerConfig, owner PermitReader) (http.Handler, error) {
	return newHandler(config, PermitPath, owner, func(ctx context.Context, raw []byte) (any, error) {
		var request permitRequest
		if !decodeWire(raw, &request) || !request.valid() {
			return nil, routeledger.ErrInvalid
		}
		scope := request.Scope.scope()
		if scope != config.Scope || request.TargetID != config.TargetID {
			return nil, errForbidden
		}
		edit, err := owner.ReadReservedSlotEdit(ctx, scope, request.Fence.fence(), request.TargetID, request.CommandID, request.ChangeDigest)
		reply := permitResponse{Version: wireVersion, Scope: request.Scope, Edit: wireEdit(edit)}
		if err != nil || !request.matches(reply) {
			return nil, routeledger.ErrUnavailable
		}
		return reply, nil
	})
}

// NewAppliedHandler serves the route owner's applied edit to an independent workload observer.
func NewAppliedHandler(config HandlerConfig, owner AppliedReader) (http.Handler, error) {
	return newHandler(config, AppliedPath, owner, func(ctx context.Context, raw []byte) (any, error) {
		var request appliedRequest
		if !decodeWire(raw, &request) || !request.valid() {
			return nil, routeledger.ErrInvalid
		}
		if request.Scope.scope() != config.Scope || request.TargetID != config.TargetID {
			return nil, errForbidden
		}
		edit, err := owner.ReadAppliedSlot(ctx, request.Fence.fence(), request.TargetID)
		reply := appliedResponse{Version: wireVersion, Scope: request.Scope, Edit: wireEdit(edit)}
		if err != nil || !request.matches(reply) {
			return nil, routeledger.ErrUnavailable
		}
		return reply, nil
	})
}

// NewSettlementHandler serves the workload owner's terminal read to a route owner.
func NewSettlementHandler(config HandlerConfig, owner routeledger.SlotSettlementAuthority) (http.Handler, error) {
	return newHandler(config, SettlementPath, owner, func(ctx context.Context, raw []byte) (any, error) {
		var request settlementRequest
		if !decodeWire(raw, &request) || !request.valid() {
			return nil, routeledger.ErrInvalid
		}
		scope := request.Scope.scope()
		if scope != config.Scope || request.Edit.Slot.TargetID != config.TargetID {
			return nil, errForbidden
		}
		result, err := owner.ConfirmSlotSettlement(ctx, scope, request.Edit.edit())
		if err != nil || !result.Valid() {
			return nil, routeledger.ErrUnavailable
		}
		return settlementResponse{Version: wireVersion, Scope: request.Scope, Edit: request.Edit, Result: result}, nil
	})
}

var errForbidden = errors.New("rollout bridge forbidden")

type handler struct {
	peerURI  string
	timeout  time.Duration
	path     string
	limit    int
	dispatch func(context.Context, []byte) (any, error)
}

func newHandler(config HandlerConfig, path string, owner any, dispatch func(context.Context, []byte) (any, error)) (http.Handler, error) {
	return newBoundedHandler(config, path, maxBodyBytes, owner, dispatch)
}

func newBoundedHandler(config HandlerConfig, path string, limit int, owner any, dispatch func(context.Context, []byte) (any, error)) (http.Handler, error) {
	if nilOwner(owner) || !config.Scope.Valid() || !jwsv1.ValidID(config.TargetID) {
		return nil, routeledger.ErrInvalid
	}
	return newPeerHandler(config.PeerURI, config.Timeout, path, limit, dispatch)
}

func newPeerHandler(peerURI string, timeout time.Duration, path string, limit int, dispatch func(context.Context, []byte) (any, error)) (http.Handler, error) {
	if !ownerhttp.ValidPeerURI(peerURI) || timeout < 0 || dispatch == nil {
		return nil, routeledger.ErrInvalid
	}
	if timeout == 0 {
		timeout = defaultTimeout
	}
	return &handler{peerURI: peerURI, timeout: timeout, path: path, limit: limit, dispatch: dispatch}, nil
}

func nilOwner(owner any) bool {
	value := reflect.ValueOf(owner)
	switch value.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != h.path || r.URL.Opaque != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authenticated(r) {
		fail(w, errForbidden)
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.Fragment != "" ||
		r.URL.User != nil || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Idempotency-Key")) != 0 ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		fail(w, routeledger.ErrInvalid)
		return
	}
	if !jsonRequest(r.Header.Values("Content-Type")) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	if r.ContentLength > int64(h.limit) {
		fail(w, &http.MaxBytesError{Limit: int64(h.limit)})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(h.limit)))
	if err != nil {
		fail(w, err)
		return
	}
	if len(r.Trailer) != 0 {
		fail(w, routeledger.ErrInvalid)
		return
	}
	if !h.authenticated(r) {
		fail(w, errForbidden)
		return
	}
	if ctx.Err() != nil {
		fail(w, ctx.Err())
		return
	}
	reply, err := h.dispatch(ctx, raw)
	if ctx.Err() != nil {
		err = routeledger.ErrUnavailable
	}
	if err != nil {
		fail(w, err)
		return
	}
	payload, err := json.Marshal(reply)
	if err != nil || len(payload) > h.limit {
		fail(w, routeledger.ErrUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(payload)
}

func (h *handler) authenticated(r *http.Request) bool {
	return r.TLS != nil && r.TLS.Version == tls.VersionTLS13 && ownerhttp.PeerValidAt(*r.TLS, time.Now()) &&
		ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], h.peerURI)
}

func jsonRequest(headers []string) bool {
	if len(headers) != 1 {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(headers[0])
	return err == nil && mediaType == "application/json" &&
		(len(params) == 0 || (len(params) == 1 && strings.EqualFold(params["charset"], "utf-8")))
}

func fail(w http.ResponseWriter, err error) {
	var limit *http.MaxBytesError
	switch {
	case errors.As(err, &limit):
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
	case errors.Is(err, errForbidden):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, routeledger.ErrInvalid):
		http.Error(w, "invalid rollout request", http.StatusBadRequest)
	default:
		http.Error(w, "rollout owner unavailable", http.StatusServiceUnavailable)
	}
}
