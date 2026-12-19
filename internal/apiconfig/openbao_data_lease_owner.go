// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
)

type databaseDataLeaseRegistry interface {
	ResolveEnrollment(context.Context, dborderowner.OpenBaoDatabaseDataAccess) (dborderowner.OpenBaoDatabaseDataIssuerEnrollment, error)
	Sign(context.Context, dborderowner.OpenBaoDatabaseDataFenceRequest) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error)
}

func openBaoDataLeaseHandler(installation string, caller referencemeta.DatabaseOwnerPeer, timeout time.Duration,
	registry func(dborderowner.Scope) (databaseDataLeaseRegistry, error),
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		path := r.URL.RequestURI()
		if path != DatabaseDataEnrollmentPath && path != DatabaseDataLeasePath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validOpenBaoLeaseCaller(r.TLS, caller) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		raw, ok := readOpenBaoLeaseRequest(w, r, databaseDataLeaseLimit)
		if !ok {
			return
		}
		if !validOpenBaoLeaseCaller(r.TLS, caller) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		var reply any
		var err error
		switch path {
		case DatabaseDataEnrollmentPath:
			reply, err = resolveDatabaseDataEnrollment(ctx, raw, installation, registry)
		case DatabaseDataLeasePath:
			reply, err = signDatabaseDataLease(ctx, raw, installation, registry)
		}
		if !validOpenBaoLeaseCaller(r.TLS, caller) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if ctx.Err() != nil {
			err = dborderowner.ErrUnavailable
		}
		if err != nil {
			writeDatabaseDataLeaseError(w, err)
			return
		}
		body, err := json.Marshal(reply)
		if err != nil || len(body) > databaseDataLeaseLimit {
			writeDatabaseDataLeaseError(w, dborderowner.ErrUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}

func resolveDatabaseDataEnrollment(ctx context.Context, raw []byte, installation string,
	registry func(dborderowner.Scope) (databaseDataLeaseRegistry, error),
) (databaseDataEnrollmentReply, error) {
	var none databaseDataEnrollmentReply
	var request databaseDataEnrollmentRequest
	if !decodeOpenBaoLeaseJSON(raw, &request) || request.Challenge == ([sha256.Size]byte{}) ||
		request.Access.Scope.InstallationID != installation || !validDatabaseDataEnrollmentAccess(request.Access) {
		return none, dborderowner.ErrInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, request.Access.EvidenceExpiresAt)
	defer cancel()
	owner, err := registry(databaseMetadataWorkloadScope(request.Access.Scope))
	if err != nil {
		return none, err
	}
	entry, err := owner.ResolveEnrollment(ctx, request.Access)
	if err != nil {
		return none, err
	}
	if ctx.Err() != nil || entry.SourceID != request.Access.Selector.SourceID || entry.Enrollment != request.Access.Enrollment ||
		!currentDatabaseDataEnrollment(entry) {
		return none, dborderowner.ErrUnavailable
	}
	entry.PolicyExpiresAt = entry.PolicyExpiresAt.UTC()
	return databaseDataEnrollmentReply{Challenge: request.Challenge, Enrollment: entry}, nil
}

func signDatabaseDataLease(ctx context.Context, raw []byte, installation string,
	registry func(dborderowner.Scope) (databaseDataLeaseRegistry, error),
) (dborderowner.OpenBaoDatabaseDataSignedFenceLease, error) {
	var none dborderowner.OpenBaoDatabaseDataSignedFenceLease
	var request dborderowner.OpenBaoDatabaseDataFenceRequest
	if !decodeOpenBaoLeaseJSON(raw, &request) || request.Pin.Scope.InstallationID != installation || !validDatabaseDataLeaseRequest(request) {
		return none, dborderowner.ErrInvalid
	}
	owner, err := registry(request.Pin.Scope)
	if err != nil {
		return none, err
	}
	return owner.Sign(ctx, request)
}

func writeDatabaseDataLeaseError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, dborderowner.ErrInvalid):
		http.Error(w, "invalid data lease request", http.StatusBadRequest)
	case errors.Is(err, dborderowner.ErrDenied):
		http.Error(w, "data lease denied", http.StatusForbidden)
	case errors.Is(err, dborderowner.ErrNotFound):
		http.Error(w, "data enrollment unavailable", http.StatusNotFound)
	default:
		http.Error(w, "data lease authority unavailable", http.StatusServiceUnavailable)
	}
}
