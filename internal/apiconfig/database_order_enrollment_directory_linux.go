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

// serveEnrollment shares the publication peer, exact URI checks, bounded
// request body, deadline and concurrency slots with the live writer route.
// It never consults a provider that the requested enrollment must create.
func (d databasePublicationDirectory) serveEnrollment(ctx context.Context, w http.ResponseWriter, r *http.Request, raw []byte, started time.Time) {
	directory := d.writers.enrollments
	if directory == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var work kindidentity.BaoDatabaseControllerWorkRequest
	var confirm kindidentity.BaoDatabaseEnrollmentConfirmationRequest
	var report kindidentity.BaoDatabaseEnrollmentReportRequest
	var scope *dborderowner.Scope
	limit := kindidentity.BaoDatabaseControllerWorkLimit
	switch r.RequestURI {
	case kindidentity.BaoDatabaseControllerWorkPath:
		if !kindidentity.DecodeBaoDatabaseControllerPacket(raw, &work) || !work.Valid() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if work.InstallationID != d.scope.InstallationID {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	case kindidentity.BaoDatabaseEnrollmentConfirmationPath:
		if !kindidentity.DecodeBaoDatabaseControllerPacket(raw, &confirm) || !confirm.Valid() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !d.allowsScope(confirm.Scope) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		limit = kindidentity.BaoDatabaseEnrollmentConfirmationLimit
		scope = &confirm.Scope
	case kindidentity.BaoDatabaseEnrollmentReportPath:
		if !kindidentity.DecodeBaoDatabaseEnrollmentReportPacket(raw, &report) || !report.Valid(time.Now()) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !d.allowsScope(report.Receipt.Scope) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		limit = kindidentity.BaoDatabaseEnrollmentReportLimit
		scope = &report.Receipt.Scope
	default:
		w.WriteHeader(http.StatusForbidden)
		return
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	entry := directory.candidate(scope, d.allowsScope)
	var observation kindidentity.DatabaseEnrollmentConfirmation
	if entry != nil {
		var err error
		observation, err = directory.observe(ctx, entry)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if observation.ValidUntil.Before(deadline) {
			deadline = observation.ValidUntil
		}
	}

	var reply any
	if r.RequestURI == kindidentity.BaoDatabaseEnrollmentReportPath {
		if entry == nil || directory.reports == nil ||
			databaseEnrollmentReportAuthorization(observation) != databaseEnrollmentReportAuthorization(report.Assignment) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		value, err := directory.reports.Report(ctx, report, started)
		if err != nil || !value.Valid(report, started, time.Now()) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if value.Observation.Assignment.ValidUntil.Before(deadline) {
			deadline = value.Observation.Assignment.ValidUntil
		}
		if report.Assignment.ValidUntil.Before(deadline) {
			deadline = report.Assignment.ValidUntil
		}
		reply = value
	} else if scope != nil {
		value := kindidentity.BaoDatabaseEnrollmentConfirmationResponse{Request: confirm, Confirmation: observation}
		if entry == nil || !value.Valid(confirm, started, time.Now()) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		reply = value
	} else {
		value := kindidentity.BaoDatabaseControllerWorkResponse{Request: work}
		if entry != nil {
			value.Work = &kindidentity.BaoDatabaseControllerWork{Scope: observation.Scope,
				EnrollmentGeneration: observation.EnrollmentGeneration, PublicationKeys: entry.keys}
		}
		if !value.Valid(work) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		reply = value
	}
	body, err := json.Marshal(reply)
	response := http.NewResponseController(w)
	if err != nil || len(body) > limit || response.SetWriteDeadline(deadline) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	// Match the exact object after every potentially blocking read. A
	// refreshed assignment cannot inherit a reply for a previous lifetime.
	directory.mu.Lock()
	defer directory.mu.Unlock()
	if entry != nil {
		current := directory.byScope[entry.confirmed.Binding.Scope]
		if current == nil || current.Value != entry {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}
	now := time.Now()
	if ctx.Err() != nil || !now.Before(deadline) || !providerProbePeer(d.peer, r.TLS, now) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if _, err := w.Write(body); err == nil {
		_ = response.Flush()
	}
}
