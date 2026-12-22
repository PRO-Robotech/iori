// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"time"
)

const maxBrowserStorageClockSkew = 5 * time.Second

type gatewaySessionStorage struct {
	transport http.RoundTripper
	endpoint  string
	scope     [sha256.Size]byte
	scopeHex  string
	keys      *sessionKeys
}

var _ sessionPersistence = (*gatewaySessionStorage)(nil)

// NewGatewaySessionStore keeps the browser ceremony on the Gateway and uses
// the API for durable opaque records. The transport must authenticate the API
// and present the Gateway client identity over mTLS.
func NewGatewaySessionStore(config SessionConfig, binding PostgresSessionBinding, activeKey string, secrets map[string][]byte,
	apiOrigin string, transport http.RoundTripper,
) (*SessionStore, error) {
	if transport == nil || !isCanonicalHTTPSOrigin(apiOrigin) || apiOrigin == config.PortalOrigin {
		return nil, errors.New("Gateway browser storage requires its exact HTTPS API origin and mTLS transport")
	}
	if len(secrets) > maxBrowserSessionKeys {
		return nil, errors.New("Gateway browser session key ring exceeds the supported size")
	}
	digest, err := browserStorageScope(config, binding)
	if err != nil {
		return nil, err
	}
	keys, err := newSessionKeys(activeKey, secrets)
	if err != nil {
		return nil, err
	}
	storage := &gatewaySessionStorage{
		transport: transport, endpoint: apiOrigin + BrowserSessionStoragePath,
		scope: digest, scopeHex: hex.EncodeToString(digest[:]), keys: keys,
	}
	sessions, err := newSessionStore(config, storage)
	if err != nil {
		return nil, err
	}
	sessions.binding = &binding
	return sessions, nil
}

func (g *gatewaySessionStorage) create(ctx context.Context, peer netip.Addr, build func(time.Time) (*session, error)) (storedSession, error) {
	if !peer.IsValid() || peer.Zone() != "" || build == nil {
		return storedSession{}, ErrInvalidSessionRequest
	}
	ctx, cancel := context.WithTimeout(ctx, sessionStorageTimeout)
	defer cancel()
	clock, err := g.exchange(ctx, browserStorageRequest{Operation: browserStorageClock})
	if err != nil {
		return storedSession{}, err
	}
	entry, err := build(clock.Time)
	if err != nil {
		return storedSession{}, err
	}
	if !isGatewayBrowserSession(entry) || entry.phase != waitingOAuth {
		return storedSession{}, ErrInvalidSessionRequest
	}
	record, err := g.seal(entry, 1)
	if err != nil {
		return storedSession{}, err
	}
	peerHash, peerRing := g.keys.peerDigests(g.scope, peer)
	_, err = g.exchange(ctx, browserStorageRequest{
		Operation: browserStorageCreate, Record: record, Peer: peerHash, PeerRing: peerRing,
	})
	if err != nil {
		return storedSession{}, err
	}
	return storedSession{entry: entry, version: 1, now: clock.Time}, nil
}

func isGatewayBrowserSession(entry *session) bool {
	return entry != nil && entry.revisionURL != "" &&
		(entry.phase == waitingOAuth || entry.phase == exchangingOAuth || entry.phase == viewingRevision)
}

func (g *gatewaySessionStorage) seal(entry *session, version int64) (*browserStorageRecord, error) {
	row, err := describeSession(entry, version)
	if err != nil {
		return nil, err
	}
	sealed, err := g.keys.seal(g.scope, row, entry)
	if err != nil {
		return nil, err
	}
	return newBrowserStorageRecord(row, sealed), nil
}

func (g *gatewaySessionStorage) read(ctx context.Context, lookup sessionLookup) (storedSession, error) {
	ctx, cancel := context.WithTimeout(ctx, sessionStorageTimeout)
	defer cancel()
	return g.load(ctx, lookup)
}

func (g *gatewaySessionStorage) load(ctx context.Context, lookup sessionLookup) (storedSession, error) {
	if lookup.index > sessionByRevision || !isSessionToken(lookup.token) {
		return storedSession{}, ErrSessionNotFound
	}
	selector := &browserStorageLookup{Index: lookup.index, Hash: sessionLookupDigest(lookup.index, lookup.token)}
	response, err := g.exchange(ctx, browserStorageRequest{Operation: browserStorageRead, Lookup: selector})
	if err != nil {
		return storedSession{}, err
	}
	record := response.Record
	if !record.valid() || !record.matches(*selector) || !record.Expires.After(response.Time) {
		return storedSession{}, ErrSessionUnavailable
	}
	entry, err := g.keys.open(g.scope, record.row(), record.Sealed)
	if err != nil || !isGatewayBrowserSession(entry) {
		return storedSession{}, ErrSessionUnavailable
	}
	if !browserStorageLive(record.Expires) {
		return storedSession{}, ErrSessionNotFound
	}
	return storedSession{entry: entry, version: record.Version, now: response.Time}, nil
}

func browserStorageLive(expires time.Time) bool {
	// An admitted API clock can be ahead of the Gateway by this much. Use the
	// latest possible current time so a delayed response cannot extend a TTL.
	return expires.After(time.Now().Add(maxBrowserStorageClockSkew))
}

func (g *gatewaySessionStorage) change(ctx context.Context, lookup sessionLookup, expected int64,
	apply func(*session, time.Time) (sessionChange, error),
) (int64, error) {
	if apply == nil || expected < 0 {
		return 0, ErrInvalidSessionRequest
	}
	ctx, cancel := context.WithTimeout(ctx, sessionStorageTimeout)
	defer cancel()
	// The callback is local and can be evaluated again on an explicitly
	// rejected CAS. An ambiguous write is never retried.
	for range 4 {
		current, err := g.load(ctx, lookup)
		if err != nil {
			return 0, err
		}
		if expected != 0 && current.version != expected {
			return 0, ErrSessionNotFound
		}
		id, deadline := current.entry.id, current.entry.deadline()
		change, result := apply(current.entry, current.now)
		if current.entry.id != id || !isGatewayBrowserSession(current.entry) {
			return 0, ErrSessionUnavailable
		}
		if !browserStorageLive(deadline) {
			return 0, ErrSessionNotFound
		}
		version, err := g.commit(ctx, change, current)
		if !errors.Is(err, errBrowserStorageConflict) {
			if err != nil {
				return 0, err
			}
			return version, result
		}
		if expected != 0 {
			return 0, ErrSessionNotFound
		}
	}
	return 0, ErrSessionUnavailable
}

func (g *gatewaySessionStorage) commit(ctx context.Context, change sessionChange, current storedSession) (int64, error) {
	request := browserStorageRequest{
		Lookup:   &browserStorageLookup{Index: sessionByID, Hash: sessionLookupDigest(sessionByID, current.entry.id)},
		Expected: current.version,
	}
	var version int64
	switch change {
	case sessionUnchanged:
		return current.version, nil
	case sessionDelete:
		request.Operation = browserStorageDelete
	case sessionWrite:
		if current.version == math.MaxInt64 {
			return 0, ErrSessionUnavailable
		}
		version = current.version + 1
		record, err := g.seal(current.entry, version)
		if err != nil {
			return 0, err
		}
		if !browserStorageLive(record.Expires) {
			return 0, ErrSessionNotFound
		}
		request.Operation, request.Record = browserStorageWrite, record
	default:
		return 0, ErrSessionUnavailable
	}
	_, err := g.exchange(ctx, request)
	return version, err
}

func (g *gatewaySessionStorage) pruneExpired(context.Context) (int64, error) {
	// The API already prunes expired rows across all login scopes on its lifecycle.
	return 0, ErrSessionUnavailable
}

func (g *gatewaySessionStorage) exchange(ctx context.Context, request browserStorageRequest) (browserStorageResponse, error) {
	if ctx.Err() != nil || !request.valid() {
		return browserStorageResponse{}, ErrSessionUnavailable
	}
	body, err := json.Marshal(request)
	if err != nil || len(body) > browserStorageBodyLimit {
		return browserStorageResponse{}, ErrSessionUnavailable
	}
	outbound, err := http.NewRequestWithContext(ctx, http.MethodPost, g.endpoint, bytes.NewReader(body))
	if err != nil {
		return browserStorageResponse{}, ErrSessionUnavailable
	}
	// Session writes can have committed when a connection fails. Disable body replay.
	outbound.GetBody = nil
	outbound.Header.Set("Content-Type", "application/json")
	outbound.Header.Set(browserStorageScopeHeader, g.scopeHex)
	response, err := g.transport.RoundTrip(outbound)
	if response != nil && response.Body != nil {
		defer response.Body.Close()
	}
	if err != nil || response == nil || ctx.Err() != nil {
		return browserStorageResponse{}, ErrSessionUnavailable
	}
	decoded, err := g.decodeResponse(response, request.Operation)
	if ctx.Err() != nil {
		return browserStorageResponse{}, ErrSessionUnavailable
	}
	return decoded, err
}

func (g *gatewaySessionStorage) decodeResponse(response *http.Response, operation string) (browserStorageResponse, error) {
	var decoded browserStorageResponse
	if !sameBrowserStorageScope(response.Header, g.scopeHex) {
		return decoded, ErrSessionUnavailable
	}
	switch response.StatusCode {
	case http.StatusOK:
		if operation != browserStorageRead && operation != browserStorageClock ||
			response.Body == nil || response.Header.Get("Content-Type") != "application/json" {
			return decoded, ErrSessionUnavailable
		}
		reader := &io.LimitedReader{R: response.Body, N: browserStorageBodyLimit + 1}
		if err := decodeBrowserStorageJSON(reader, &decoded); err != nil || reader.N == 0 || decoded.Time.IsZero() ||
			(operation == browserStorageClock && decoded.Record != nil) {
			return browserStorageResponse{}, ErrSessionUnavailable
		}
		now := time.Now()
		if decoded.Time.Before(now.Add(-maxBrowserStorageClockSkew)) || decoded.Time.After(now.Add(maxBrowserStorageClockSkew)) {
			return browserStorageResponse{}, ErrSessionUnavailable
		}
		return decoded, nil
	case http.StatusNoContent:
		if operation == browserStorageCreate || operation == browserStorageWrite || operation == browserStorageDelete {
			return decoded, nil
		}
	case http.StatusNotFound:
		if operation == browserStorageRead {
			return decoded, ErrSessionNotFound
		}
	case http.StatusConflict:
		if operation == browserStorageWrite || operation == browserStorageDelete {
			return decoded, errBrowserStorageConflict
		}
	case http.StatusTooManyRequests:
		if operation == browserStorageCreate {
			return decoded, ErrSessionRateLimited
		}
	}
	return decoded, ErrSessionUnavailable
}
