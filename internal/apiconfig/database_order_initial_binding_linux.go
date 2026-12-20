//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

// The platform controller can ask for one pre-CAS observation over the same
// authenticated, bounded directory connection used for publication. Only a
// fresh V2 report and a live scoped effect writer can answer the request.
func (d databasePublicationDirectory) serveInitialBinding(ctx context.Context, w http.ResponseWriter, r *http.Request, raw []byte, started time.Time) {
	var req kindidentity.BaoDatabaseInitialBindingRequest
	if !kindidentity.DecodeBaoDatabaseInitialBindingPacket(raw, &req) || !req.Valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !d.allowsScope(req.Key.Scope) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	s := d.writers
	entry, err := s.lookup(ctx, req.Key.Scope)
	if err != nil || entry.readInitial == nil || s.enrollments == nil || s.enrollments.reports == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	committed := false
	_, err = readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (struct{}, error) {
		reply, err := s.readInitialBinding(read, entry, req, started)
		if err != nil {
			return struct{}{}, err
		}
		wire, err := json.Marshal(reply)
		if err != nil || len(wire) > kindidentity.BaoDatabaseInitialBindingLimit {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		now := time.Now()
		if s.current != entry || !entry.active() || read.Err() != nil || !reply.Valid(req, started, now) || !providerProbePeer(d.peer, r.TLS, now) {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		response := http.NewResponseController(w)
		if err := response.SetWriteDeadline(reply.Confirmation.Assignment.ValidUntil); err != nil {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(wire)))
		committed = true
		if _, err := w.Write(wire); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, response.Flush()
	})
	if err != nil && !committed {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}
