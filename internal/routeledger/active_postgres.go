// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeledger

import (
	"context"
	"net/url"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/routeprobe"
	"github.com/PRO-Robotech/iori/internal/store"
)

type ActiveStoreConfig struct {
	Scope                               Scope
	ComponentID, Endpoint, ControllerID string
	Probe                               ActiveProbe
}

// ActiveStore reads a durable active route history and optionally captures
// new observations using a separate scoped database identity.
type ActiveStore struct {
	reader, capture                     *pgxpool.Pool
	wal                                 store.WALAuthority
	scope                               Scope
	key                                 routeKey
	componentID, endpoint, controllerID string
	probePath                           string
	probe                               ActiveProbe
}

func OpenActive(ctx context.Context, readConfig, captureConfig *pgxpool.Config, wal store.WALAuthority, cfg ActiveStoreConfig) (*ActiveStore, error) {
	if readConfig == nil || wal == nil || !cfg.Scope.Valid() || !idPattern.MatchString(cfg.ComponentID) || cfg.Endpoint == "" ||
		(captureConfig == nil) != (cfg.ControllerID == "") || (captureConfig == nil) != (cfg.Probe == nil) ||
		(captureConfig != nil && (!idPattern.MatchString(cfg.ControllerID) || readConfig.ConnConfig.User == captureConfig.ConnConfig.User)) {
		return nil, ErrInvalid
	}
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil ||
		endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return nil, ErrInvalid
	}
	path := endpoint.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !routeprobe.ValidPath(path) {
		return nil, ErrInvalid
	}
	id, body, err := hashedJSON("iori/route-scope/v1", cfg.Scope)
	if err != nil {
		return nil, ErrInvalid
	}
	key := routeKey{id: id, scope: body}
	pin := new(retiredDatabasePin)
	reader, err := newRoutePool(ctx, readConfig, observerAdmission(pin, key, activeObserver(false), nil))
	if err != nil {
		return nil, err
	}
	result := &ActiveStore{reader: reader, wal: wal, scope: cfg.Scope, key: key, componentID: cfg.ComponentID,
		endpoint: cfg.Endpoint, controllerID: cfg.ControllerID, probe: cfg.Probe, probePath: path}
	if captureConfig != nil {
		capture, err := newRoutePool(ctx, captureConfig, observerAdmission(pin, key, activeObserver(true), &cfg.ControllerID))
		if err != nil {
			result.Close()
			return nil, err
		}
		result.capture = capture
	}
	return result, nil
}

func (s *ActiveStore) Close() {
	s.reader.Close()
	if s.capture != nil {
		s.capture.Close()
	}
}

func activeObserver(capture bool) observerProfile {
	const profileHash = "d0a78f6665dd24eb3adfe78c69834dd5ab2f50548ce1c286a85862c5cefc4ccb"
	const lockHash = "bfeb2eccec8a05255fcfad449619be682ebc68d6cdbbec4afecc8a8ee84e5307"
	const readHash = "ee01cf241bf6ab207f6e8d19e1027c7a1475210c2a8ff6b3f5004b1ac7f214fa"
	const beginHash = "478f23a9f24f791b8f322f7bc63e32557a1d2d926b04f0d6af086ccb737f2cc5"
	const captureHash = "d2a088878287785617b1630138ccb04d61e9b3b4fe763fa177b881a448f1fe58"
	readSettings := []string{"search_path=pg_catalog, pg_temp"}
	captureSettings := []string{"search_path=pg_catalog, pg_temp", "TimeZone=UTC"}
	role := "iori_route_active_reader"
	if capture {
		role = "iori_route_active_collector"
	}
	return observerProfile{role: role, checkSQL: `SELECT iori_route.active_profile($1::jsonb, $2::text)`,
		tables:    []string{"routes", "commands", "requests", "active_starts", "active_snapshots", "snapshot_access"},
		protected: []string{"active_starts", "active_snapshots", "snapshot_access"},
		routines: []observerRoutine{
			{Signature: "iori_route.active_profile(jsonb,text)", Hash: profileHash, Volatility: "s",
				Settings: readSettings, Language: "sql", Result: "boolean", SecurityDefiner: true, Allowed: true},
			{Signature: "iori_route.lock_active_route(text,jsonb,bigint,bigint,text,text,text,text,text)", Hash: lockHash, Volatility: "v",
				Settings: readSettings, Language: "plpgsql", Result: "iori_route.routes"},
			{Signature: "iori_route.read_active(text,jsonb,text[])", Hash: readHash, Volatility: "s",
				Settings: readSettings, Language: "plpgsql", Result: "record", ReturnsSet: true, SecurityDefiner: true, Allowed: !capture},
			{Signature: "iori_route.begin_active(text,jsonb,bigint,bigint,text,text,text,text,text,text)", Hash: beginHash, Volatility: "v",
				Settings: captureSettings, Language: "plpgsql", Result: "jsonb", SecurityDefiner: true, Allowed: capture},
			{Signature: "iori_route.capture_active(text,jsonb,bigint,bigint,text,text,text,text,text,bigint,timestamptz,text,integer,text,text,text)", Hash: captureHash,
				Volatility: "v", Settings: captureSettings, Language: "plpgsql", Result: "jsonb", SecurityDefiner: true, Allowed: capture},
		}}
}
