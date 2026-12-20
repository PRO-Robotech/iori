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

	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func (d databasePublicationDirectory) serveEnrollmentReport(ctx context.Context, w http.ResponseWriter, r *http.Request, raw []byte, started time.Time) {
	directory := d.writers.enrollments
	if directory == nil || directory.reports == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var report kindidentity.BaoDatabaseEnrollmentReportRequest
	if !kindidentity.DecodeBaoDatabaseEnrollmentReportPacket(raw, &report) || !report.Valid(time.Now()) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	scope := report.Receipt.Scope
	if !d.allowsScope(scope) {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	deadline, ok := ctx.Deadline()
	entry := directory.candidate(scope)
	if !ok || entry == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	observation, err := directory.observe(ctx, entry)
	if err != nil || databaseEnrollmentReportAuthorization(observation) != databaseEnrollmentReportAuthorization(report.Assignment) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	reply, err := directory.reports.Report(ctx, report, started)
	if err != nil || !reply.Valid(report, started, time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	for _, until := range []time.Time{observation.ValidUntil, reply.Observation.Assignment.ValidUntil, report.Assignment.ValidUntil} {
		if until.Before(deadline) {
			deadline = until
		}
	}
	body, err := json.Marshal(reply)
	response := http.NewResponseController(w)
	if err != nil || len(body) > kindidentity.BaoDatabaseEnrollmentReportLimit || response.SetWriteDeadline(deadline) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	// Match the exact object after every potentially blocking read. A
	// refreshed assignment cannot inherit a reply for a previous lifetime.
	directory.mu.Lock()
	defer directory.mu.Unlock()
	now := time.Now()
	if directory.byScope[scope] != entry || ctx.Err() != nil || !now.Before(deadline) || !providerProbePeer(d.peer, r.TLS, now) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if _, err := w.Write(body); err == nil {
		_ = response.Flush()
	}
}
