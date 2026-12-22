// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/store"
)

type browserStorageHandler struct {
	scope   string
	backend browserStorageBackend
}

// NewBrowserSessionHandler binds the opaque browser storage API to the
// installation's configured Gateway browser profile and admitted writer pool.
func NewBrowserSessionHandler(pool *pgxpool.Pool, wal store.WALAuthority, config SessionConfig, binding PostgresSessionBinding) (http.Handler, error) {
	scope, err := browserStorageScope(config, binding)
	if err != nil {
		return nil, err
	}
	database, err := newSessionPostgres(pool, wal, scope)
	if err != nil {
		return nil, err
	}
	return &browserStorageHandler{
		scope: hex.EncodeToString(scope[:]), backend: &browserSessionPostgres{database},
	}, nil
}

func sameBrowserStorageScope(header http.Header, expected string) bool {
	values := header.Values(browserStorageScopeHeader)
	return len(values) == 1 && values[0] == expected
}

func (h *browserStorageHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.Path != BrowserSessionStoragePath || r.URL.RawPath != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !metricsgrant.ClientPeer(r.TLS, metricsgrant.GatewayCaller, time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	// The scope header checks configuration agreement. The server always uses the
	// scope fixed by the handler and never uses the header to choose a SQL scope.
	if !sameBrowserStorageScope(r.Header, h.scope) || r.Header.Get("Content-Type") != "application/json" || r.Body == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var request browserStorageRequest
	if err := decodeBrowserStorageJSON(http.MaxBytesReader(w, r.Body, browserStorageBodyLimit), &request); err != nil || !request.valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set(browserStorageScopeHeader, h.scope)
	ctx, cancel := context.WithTimeout(r.Context(), sessionStorageTimeout)
	defer cancel()
	response, err := h.backend.execute(ctx, request)
	switch {
	case errors.Is(err, ErrSessionNotFound):
		w.WriteHeader(http.StatusNotFound)
	case errors.Is(err, errBrowserStorageConflict):
		w.WriteHeader(http.StatusConflict)
	case errors.Is(err, ErrSessionRateLimited):
		w.WriteHeader(http.StatusTooManyRequests)
	case err != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
	case request.Operation == browserStorageClock || request.Operation == browserStorageRead:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

type browserSessionPostgres struct{ *sessionPostgres }

func (p *browserSessionPostgres) execute(ctx context.Context, request browserStorageRequest) (browserStorageResponse, error) {
	mode := pgx.ReadWrite
	if request.Operation == browserStorageRead || request.Operation == browserStorageClock {
		mode = pgx.ReadOnly
	}
	var response browserStorageResponse
	var outcome error
	err := p.scopedTransaction(ctx, mode, func(tx pgx.Tx) (bool, error) {
		response, outcome = p.apply(ctx, tx, request)
		switch {
		case outcome == nil, errors.Is(outcome, ErrSessionRateLimited):
			// A quota denial can commit the removal of an earlier viewer.
			return true, nil
		case errors.Is(outcome, ErrSessionNotFound), errors.Is(outcome, errBrowserStorageConflict):
			return false, nil
		default:
			return false, outcome
		}
	})
	if err != nil {
		return browserStorageResponse{}, ErrSessionUnavailable
	}
	return response, outcome
}

func (p *browserSessionPostgres) apply(ctx context.Context, tx pgx.Tx, request browserStorageRequest) (browserStorageResponse, error) {
	var response browserStorageResponse
	switch request.Operation {
	case browserStorageClock:
		var err error
		response.Time, err = sessionDatabaseTime(ctx, tx)
		return response, err
	case browserStorageRead:
		current, err := p.readOpaque(ctx, tx, request.Lookup.Index, request.Lookup.Hash, false)
		if err != nil {
			return response, err
		}
		response.Time, response.Record = current.now, newBrowserStorageRecord(current.row, current.sealed)
		return response, nil
	case browserStorageCreate:
		return response, p.createBrowserRecord(ctx, tx, request)
	case browserStorageWrite, browserStorageDelete:
		return response, p.changeBrowserRecord(ctx, tx, request)
	default:
		return response, ErrSessionUnavailable
	}
}

func (p *browserSessionPostgres) createBrowserRecord(ctx context.Context, tx pgx.Tx, request browserStorageRequest) error {
	quota, err := p.lockCreationQuota(ctx, tx, request.Peer, request.PeerRing)
	if err != nil {
		return err
	}
	row := request.Record.row()
	if !row.expires.After(quota.now) || row.expires.After(quota.now.Add(sessionLifetime)) {
		return ErrSessionUnavailable
	}
	if err := p.reserveCreation(ctx, tx, quota, row); err != nil {
		return err
	}
	return p.insertSession(ctx, tx, quota, row, request.Record.Sealed)
}

func (p *browserSessionPostgres) changeBrowserRecord(ctx context.Context, tx pgx.Tx, request browserStorageRequest) error {
	current, err := p.readOpaque(ctx, tx, sessionByID, request.Lookup.Hash, true)
	if errors.Is(err, ErrSessionNotFound) || err == nil && current.row.version != request.Expected {
		return errBrowserStorageConflict
	}
	if err != nil {
		return err
	}
	now, err := sessionDatabaseTime(ctx, tx)
	if err != nil {
		return err
	}
	if !current.row.expires.After(now) {
		return errBrowserStorageConflict
	}
	if request.Operation == browserStorageDelete {
		return p.deleteSession(ctx, tx, current.row.id, current.row.version)
	}
	row := request.Record.row()
	if !bytes.Equal(current.row.revision, row.revision) || !row.expires.After(now) || row.expires.After(now.Add(revisionSessionLifetime)) {
		return ErrSessionUnavailable
	}
	return p.updateSession(ctx, tx, current.row.version, row, request.Record.Sealed)
}
