// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsproxy

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/httpbody"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

// Attempts must atomically consume the request ID across replicas. Only an
// unambiguous, confirmed first use can authorize a backend read.
type Attempts interface {
	Consume(context.Context, string, string, time.Time) (bool, error)
}

type Reader interface {
	ReadBound(context.Context, store.Address, appmetrics.Query, contract.Tenant, []appmetrics.RouteWindow) ([]appmetrics.Sample, error)
}

// Interval is an interval of complete ownership evidence across all components.
type Interval struct{ Start, End int64 }

type Scope struct {
	Target     metricsgrant.Target
	Tenant     contract.Tenant
	Windows    []appmetrics.RouteWindow
	Covered    []Interval
	ValidUntil time.Time
}

type Resolve func(context.Context, string, appmetrics.Query) (Scope, error)

type Config struct {
	Trust       metricsgrant.Trust
	PublicKey   func() (ed25519.PublicKey, error)
	Resolve     Resolve
	Attempts    Attempts
	Reader      Reader
	Concurrency int
}

type handler struct {
	cfg   Config
	slots chan struct{}
}

func NewHandler(cfg Config) (http.Handler, error) {
	if !cfg.Trust.Valid() || cfg.PublicKey == nil || cfg.Resolve == nil || cfg.Attempts == nil || cfg.Reader == nil ||
		cfg.Concurrency < 1 || cfg.Concurrency > 64 {
		return nil, errors.New("invalid application metrics Proxy configuration")
	}
	return &handler{cfg: cfg, slots: make(chan struct{}, cfg.Concurrency)}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	now := time.Now()
	until := metricsgrant.ClientDeadline(r.TLS, metricsgrant.APICaller, now)
	if until.IsZero() {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != Path || r.URL.RawPath != "" || r.URL.RawQuery != "" ||
		r.URL.ForceQuery || r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" || r.URL.User != nil ||
		r.Body == nil || r.ContentLength <= 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		!slices.Equal(r.Header.Values("Content-Type"), []string{"application/json"}) || !allowedHeaders(r.Header) ||
		httpbody.Cap(w, r, requestLimit) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	if budget := now.Add(serverBudget); budget.Before(until) {
		until = budget
	}
	ctx, cancel := context.WithDeadline(r.Context(), until)
	defer cancel()
	raw, err := io.ReadAll(r.Body)
	var input request
	if err != nil || int64(len(raw)) != r.ContentLength || !exactJSON(raw, &input) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	reply, status := h.read(ctx, input.Proof)
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	// A backend may ignore cancellation. Never send its result past the
	// cutoff of the authenticated API connection, even on a reused socket.
	now = time.Now()
	if ctx.Err() != nil || !now.Before(until) || !metricsgrant.ClientPeer(r.TLS, metricsgrant.APICaller, now) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(reply)
}

func allowedHeaders(headers http.Header) bool {
	for name := range headers {
		switch http.CanonicalHeaderKey(name) {
		case "Content-Type", "Content-Length", "Accept", "User-Agent", "Cache-Control", "Connection", "Accept-Encoding":
		default:
			return false
		}
	}
	return true
}

func (h *handler) read(ctx context.Context, proof string) ([]byte, int) {
	key, err := h.cfg.PublicKey()
	if err != nil || ctx.Err() != nil {
		return nil, http.StatusServiceUnavailable
	}
	ctx, claims, ok := metricsgrant.VerifyQuery(ctx, proof, h.cfg.Trust, key, time.Now())
	if !ok {
		return nil, http.StatusForbidden
	}
	ctx, cancel := context.WithDeadline(ctx, claims.ExpiresAt())
	defer cancel()
	scope, err := h.cfg.Resolve(ctx, claims.Target.EnvironmentID, claims.Query)
	if err != nil || ctx.Err() != nil {
		return nil, http.StatusServiceUnavailable
	}
	if !scope.matches(claims, time.Now()) {
		return nil, http.StatusForbidden
	}
	consumed, err := h.cfg.Attempts.Consume(ctx, claims.InstallationID, claims.RequestID, claims.ExpiresAt())
	if err != nil || ctx.Err() != nil {
		return nil, http.StatusServiceUnavailable
	}
	if !consumed {
		return nil, http.StatusForbidden
	}
	// A claim or a backend exchange may outlive a route, a signing key or
	// a projection. Recheck immediately before dispatch and before returning.
	if !h.current(ctx, proof, claims, scope) {
		return nil, http.StatusServiceUnavailable
	}
	rows, err := h.cfg.Reader.ReadBound(ctx, targetAddress(scope.Target), claims.Query, scope.Tenant, slices.Clone(scope.Windows))
	if err != nil || !validSamples(claims.Query, rows) || !h.current(ctx, proof, claims, scope) {
		return nil, http.StatusServiceUnavailable
	}
	complete := make([]appmetrics.Sample, 0, len(rows))
	for _, row := range rows {
		if scope.covers(row.Timestamp-claims.Query.Step, row.Timestamp) {
			complete = append(complete, row)
		}
	}
	body, err := json.Marshal(result{RequestID: claims.RequestID, Coverage: scope.coverage(claims.Query), Samples: complete})
	if err != nil || len(body) > responseLimit || ctx.Err() != nil || !time.Now().Before(claims.ExpiresAt()) {
		return nil, http.StatusServiceUnavailable
	}
	return body, http.StatusOK
}

func (h *handler) current(ctx context.Context, proof string, c metricsgrant.Claims, old Scope) bool {
	if ctx.Err() != nil {
		return false
	}
	scope, err := h.cfg.Resolve(ctx, c.Target.EnvironmentID, c.Query)
	if err != nil || scope.Tenant != old.Tenant || !slices.Equal(scope.Windows, old.Windows) || !slices.Equal(scope.Covered, old.Covered) {
		return false
	}
	key, err := h.cfg.PublicKey()
	now := time.Now()
	if err != nil || ctx.Err() != nil || !scope.matches(c, now) {
		return false
	}
	verified, ok := metricsgrant.Verify(proof, h.cfg.Trust, key, now)
	return ok && verified == c
}

func (s Scope) matches(c metricsgrant.Claims, now time.Time) bool {
	return s.Target == c.Target && !c.ExpiresAt().After(s.ValidUntil) && s.validWindow(c.Query, now)
}

// The caller validates q against the query reference time before checking the
// projection and its freshness against the local clock.
func (s Scope) validWindow(q appmetrics.Query, now time.Time) bool {
	if s.Tenant.AccountID == 0 || s.Tenant.ProjectID == 0 || !now.Before(s.ValidUntil) ||
		len(s.Windows) == 0 || len(s.Windows) > 64 || len(s.Covered) == 0 || len(s.Covered) > 64 {
		return false
	}
	previous := q.Start
	full := false
	for _, span := range s.Covered {
		if span.Start < previous || span.Start >= span.End || span.End > q.End {
			return false
		}
		first := q.Start + ((span.Start-q.Start+q.Step-1)/q.Step)*q.Step
		full = full || first+q.Step <= span.End
		previous = span.End
	}
	// Never present an unconfirmed period as a successful zero traffic read.
	return full
}

func (s Scope) covers(start, end int64) bool {
	for _, span := range s.Covered {
		if span.Start <= start && end <= span.End {
			return true
		}
	}
	return false
}

// Align ownership evidence inwards to the public grid. No tenant IDs, route
// UIDs or routing digests are exposed to callers, even for an empty series.
func (s Scope) coverage(q appmetrics.Query) []appmetrics.Interval {
	periods := make([]appmetrics.Interval, 0, len(s.Covered))
	for _, span := range s.Covered {
		start := q.Start + ((span.Start-q.Start+q.Step-1)/q.Step)*q.Step
		end := q.Start + ((span.End-q.Start)/q.Step)*q.Step
		if end <= start {
			continue
		}
		if n := len(periods); n > 0 && periods[n-1].End == start {
			periods[n-1].End = end
			continue
		}
		periods = append(periods, appmetrics.Interval{Start: start, End: end})
	}
	return periods
}
