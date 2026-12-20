// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationcollector

import (
	"encoding/json"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

// serveWorkloadBindings gives Vector the complete current snapshot on the
// Pod-local listener.
func (c *collector) serveWorkloadBindings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	registry, err := c.read()
	if err != nil || registry == nil || r.Context().Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	now := c.clock()
	_ = json.NewEncoder(w).Encode(struct {
		Snapshot         map[string]observationregistry.WorkloadRoute    `json:"snapshot"`
		DatabaseSnapshot map[string]observationregistry.DatabaseLogRoute `json:"database_snapshot,omitempty"`
	}{Snapshot: registry.WorkloadRoutes(now), DatabaseSnapshot: registry.DatabaseLogRoutes(now)})
}
