// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sync/atomic"

	"github.com/PRO-Robotech/corelib/observability/health"
)

type probes struct {
	accepting atomic.Bool
	live      http.Handler
	ready     *health.Aggregator
	metrics   http.Handler
}

func newProbes(database, mutations func(context.Context) error, metrics http.Handler) *probes {
	return &probes{
		live: health.New(nil).LiveHandler(),
		ready: health.New([]health.Checker{
			{Name: "database", Check: database},
			{Name: "mutation_durability", Check: mutations},
		}),
		metrics: metrics,
	}
}

func (p *probes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawPath != "" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/livez":
		p.live.ServeHTTP(w, r)
	case "/readyz":
		p.serveReadiness(w, r)
	case "/metrics":
		p.metrics.ServeHTTP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (p *probes) serveReadiness(w http.ResponseWriter, r *http.Request) {
	code, body := http.StatusServiceUnavailable, readinessResponse{Status: "shutting_down"}
	if p.accepting.Load() {
		mutationsReady, down := p.ready.Evaluate(r.Context())
		if p.accepting.Load() {
			if slices.Contains(down, "database") {
				body.Status = "not_ready"
			} else {
				code = http.StatusOK
				body = readinessResponse{Status: "ready", MutationsReady: mutationsReady}
			}
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

type readinessResponse struct {
	Status         string `json:"status"`
	MutationsReady bool   `json:"mutationsReady"`
}
