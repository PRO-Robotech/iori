// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package routeedge serves a configured HTTPS route outside the Iori API.
package routeedge

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/routeprobe"
	"github.com/google/uuid"
	"golang.org/x/net/http/httpguts"
)

const maxMessageBody = 16 << 20

var (
	ErrInvalidConfig   = errors.New("invalid HTTPS route configuration")
	errBackendIdentity = errors.New("relay identity did not match the dispatch")
	hostLabel          = regexp.MustCompile("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
)

type Ledger interface {
	Admit(context.Context, routeledger.Scope, string) (routeledger.Claim, error)
	Finish(context.Context, routeledger.Scope, routeledger.Claim) error
	CompleteHTTP(context.Context, routeledger.Scope, routeledger.Claim, routeledger.HTTPOutcome) error
	LookupHTTP(context.Context, routeledger.Scope, string) (routeledger.RecordedHTTP, error)
}

type Sandbox interface {
	Open(context.Context, kubeobserve.PodProvenanceQuery) (net.Conn, kubeobserve.RuntimeIdentity, error)
	Verify(context.Context, kubeobserve.PodProvenanceQuery, kubeobserve.RuntimeIdentity) error
}

// Target is a trusted binding to the installed node and workload profile. The
// resolver selects it by the admitted backend. Incoming HTTP cannot override it.
type Target struct {
	Backend routeledger.Backend
	Pod     kubeobserve.PodProvenanceQuery
	Relay   Sandbox
}

type Config struct {
	Hostname      string
	Scope         routeledger.Scope
	Ledger        Ledger
	Resolve       func(context.Context, routeledger.Backend) (Target, error)
	Timeout       time.Duration
	RequestLimit  int64
	ResponseLimit int64
	MaxConcurrent int
}

type Handler struct {
	config Config
	slots  chan struct{}
}

func New(cfg Config) (*Handler, error) {
	if !validHostname(cfg.Hostname) || !cfg.Scope.Valid() || cfg.Ledger == nil || cfg.Resolve == nil ||
		cfg.Timeout <= 0 || cfg.Timeout > time.Minute || cfg.MaxConcurrent < 1 || cfg.MaxConcurrent > 1024 ||
		cfg.RequestLimit < 1 || cfg.RequestLimit > maxMessageBody || cfg.ResponseLimit < 1 || cfg.ResponseLimit > maxMessageBody {
		return nil, ErrInvalidConfig
	}
	return &Handler{config: cfg, slots: make(chan struct{}, cfg.MaxConcurrent)}, nil
}

func validHostname(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if !hostLabel.MatchString(part) {
			return false
		}
	}
	return true
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cfg := h.config
	if r.ProtoMajor == 1 && len(r.TransferEncoding) != 0 {
		// net/http normalizes chunked framing before calling the handler. Do
		// not reuse that incoming connection after the normalized request.
		w.Header().Set("Connection", "close")
	}
	if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version < tls.VersionTLS13 ||
		r.TLS.ServerName != cfg.Hostname || (r.Host != cfg.Hostname && r.Host != cfg.Hostname+":443") {
		http.Error(w, "misdirected HTTPS request", http.StatusMisdirectedRequest)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		http.Error(w, "route unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cfg.Timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(deadline) != nil || controller.SetWriteDeadline(deadline) != nil {
		http.Error(w, "route unavailable", http.StatusServiceUnavailable)
		return
	}
	request, err := prepareRequest(r.WithContext(ctx), cfg.RequestLimit)
	if err != nil {
		writeRequestError(w, err)
		return
	}
	nonce, probePath, valid := probeRequest(r, request)
	if !valid {
		writeRequestError(w, errInvalidRequest)
		return
	}
	request.Header.Del(routeprobe.NonceHeader)
	request.Host = cfg.Hostname
	request.Header.Set("X-Forwarded-Proto", "https")
	id, err := uuid.NewRandom()
	if err != nil {
		http.Error(w, "route unavailable", http.StatusServiceUnavailable)
		return
	}
	requestID := id.String()
	startedAt := edgeTime()
	claim, err := cfg.Ledger.Admit(ctx, cfg.Scope, requestID)
	if err != nil || claim.Scope != cfg.Scope || claim.RequestID != requestID {
		http.Error(w, "route unavailable", http.StatusServiceUnavailable)
		return
	}

	// After admission, a caller disconnect cannot establish what happened at the
	// backend. Continue under the original time bound to record its real outcome.
	dispatch, stop := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer stop()
	if ctx.Err() != nil {
		_ = cfg.Ledger.Finish(dispatch, cfg.Scope, claim)
		http.Error(w, "route unavailable", http.StatusServiceUnavailable)
		return
	}
	target, err := cfg.Resolve(dispatch, claim.Backend)
	if err != nil || target.Relay == nil || target.Backend != claim.Backend ||
		target.Pod.UID != kubeobserve.UID(claim.Backend.PodUID) {
		// Here the edge can prove it never invoked the relay. The stopped
		// record carries no HTTP witness.
		_ = cfg.Ledger.Finish(dispatch, cfg.Scope, claim)
		http.Error(w, "route unavailable", http.StatusServiceUnavailable)
		return
	}

	reply, outcome, err := forward(dispatch, target, request, cfg.ResponseLimit)
	if err != nil {
		http.Error(w, "backend response unavailable", http.StatusBadGateway)
		return
	}
	outcome.StartedAt = startedAt
	outcome.ProbeNonce, outcome.ProbePath = nonce, probePath
	if !h.confirmOutcome(dispatch, claim, outcome) {
		http.Error(w, "route unavailable", http.StatusServiceUnavailable)
		return
	}
	reply.headers.Del(routeprobe.NonceHeader)
	for name, values := range reply.headers {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.Header().Set(RequestIDHeader, claim.RequestID)
	if nonce != "" {
		w.Header().Set(routeprobe.NonceHeader, nonce)
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(reply.status)
	if len(reply.body) != 0 {
		_, _ = w.Write(reply.body)
	}
}

func probeRequest(incoming, prepared *http.Request) (nonce, probePath string, valid bool) {
	// prepareRequest canonicalizes and removes connection-specific headers.
	// Reject a nonce explicitly scoped to the incoming HTTP connection.
	values := prepared.Header.Values(routeprobe.NonceHeader)
	if len(values) == 0 {
		return "", "", len(incoming.Header.Values(routeprobe.NonceHeader)) == 0
	}
	if len(values) != 1 || !routeprobe.ValidNonce(values[0]) ||
		httpguts.HeaderValuesContainsToken(incoming.Header.Values("Connection"), routeprobe.NonceHeader) ||
		prepared.Method != http.MethodGet || prepared.URL.RawQuery != "" || prepared.URL.ForceQuery ||
		prepared.ContentLength != 0 || len(incoming.TransferEncoding) != 0 {
		return "", "", false
	}
	probePath = prepared.URL.EscapedPath()
	if probePath == "" {
		probePath = "/"
	}
	if !routeprobe.ValidPath(probePath) {
		return "", "", false
	}
	return values[0], probePath, true
}

func (h *Handler) confirmOutcome(ctx context.Context, claim routeledger.Claim, outcome routeledger.HTTPOutcome) bool {
	err := h.config.Ledger.CompleteHTTP(ctx, h.config.Scope, claim, outcome)
	if err == nil {
		return true
	}
	if !errors.Is(err, routeledger.ErrUnavailable) {
		return false
	}
	// An uncertain write can be read back without dispatching a second request.
	stored, err := h.config.Ledger.LookupHTTP(ctx, h.config.Scope, claim.RequestID)
	return err == nil && stored.Claim == claim && stored.Outcome == outcome
}

func forward(ctx context.Context, target Target, request *http.Request, limit int64) (httpReply, routeledger.HTTPOutcome, error) {
	connection, identity, err := target.Relay.Open(ctx, target.Pod)
	if err != nil {
		return httpReply{}, routeledger.HTTPOutcome{}, err
	}
	if connection == nil {
		return httpReply{}, routeledger.HTTPOutcome{}, errBackendIdentity
	}
	defer connection.Close()
	if string(identity.PodUID) != target.Backend.PodUID || string(identity.NamespaceUID) != target.Backend.NamespaceUID ||
		identity.SandboxID == "" || identity.ContainerID == "" {
		return httpReply{}, routeledger.HTTPOutcome{}, errBackendIdentity
	}
	deadline, _ := ctx.Deadline()
	if err := connection.SetDeadline(deadline); err != nil {
		return httpReply{}, routeledger.HTTPOutcome{}, err
	}
	reply, err := exchange(connection, request.WithContext(ctx), limit)
	if err != nil {
		return httpReply{}, routeledger.HTTPOutcome{}, err
	}
	completedAt := edgeTime()
	_ = connection.Close()
	if err := target.Relay.Verify(ctx, target.Pod, identity); err != nil {
		return httpReply{}, routeledger.HTTPOutcome{}, err
	}
	return reply, routeledger.HTTPOutcome{
		CompletedAt: completedAt, Status: reply.status, SandboxID: identity.SandboxID, ContainerID: identity.ContainerID,
	}, nil
}

func edgeTime() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

func writeRequestError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errRequestTooLarge):
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
	case errors.Is(err, errUnsupportedRequest):
		http.Error(w, "request method or framing unsupported", http.StatusNotImplemented)
	default:
		http.Error(w, "invalid request", http.StatusBadRequest)
	}
}
