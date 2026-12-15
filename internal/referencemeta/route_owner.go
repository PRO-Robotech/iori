// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
)

// RouteOwnerPeer enrolls an Iori API certificate for route declarations.
type RouteOwnerPeer struct {
	URI        string
	SPKISHA256 [sha256.Size]byte
}

// RouteRequest identifies a single authenticated D5 batch. Actor contains the
// original actor assertion forwarded over mTLS, without its bearer credential.
type RouteRequest struct {
	InstallationID string
	RequestID      string
	Peer           RouteOwnerPeer
	Actor          access.Actor
	Queries        []service.RouteQuery
}

// RouteProbeState describes what the live route authority can prove.
type RouteProbeState uint8

const (
	RouteUnknown RouteProbeState = iota
	RouteAdmitted
	RouteRejected
)

type RouteProbeResult struct {
	Query service.RouteQuery
	State RouteProbeState
}

// RouteProbe reads the trusted version bindings and current Kubernetes evidence
// for the whole request. Return the exact queries in input order. RouteAdmitted
// proves the same live route supports HTTPS and web traffic, with the binding
// and observed objects stable across the read. RouteRejected requires a proven
// denial, absence, or mismatch. Unknown evidence or errors fail the whole batch.
type RouteProbe func(context.Context, RouteRequest) ([]RouteProbeResult, error)

type RouteOwnerConfig struct {
	InstallationID string
	Peers          []RouteOwnerPeer
	Timeout        time.Duration
	// AuthorizeSubject checks current access for the original subject. The
	// handler supplies the exact Environment object and v_writespec relation.
	// Return access.ErrUnauthenticated only for proven original-actor rejection.
	AuthorizeSubject func(context.Context, string, string, string) (bool, error)
	Probe            RouteProbe
}

type routeOwnerHandler struct {
	config RouteOwnerConfig
	peers  map[string]RouteOwnerPeer
}

// NewRouteOwnerHandler serves D5 on a private listener requiring verified
// client certificates and bounding the network's header and body read times.
func NewRouteOwnerHandler(config RouteOwnerConfig) (http.Handler, error) {
	if !installationID.MatchString(config.InstallationID) || len(config.Peers) == 0 || config.AuthorizeSubject == nil ||
		config.Probe == nil || config.Timeout < 0 || config.Timeout > maxTimeout {
		return nil, errInvalidConfig
	}
	peers := make(map[string]RouteOwnerPeer, len(config.Peers))
	keys := make(map[[sha256.Size]byte]struct{}, len(config.Peers))
	for _, peer := range config.Peers {
		_, duplicateURI := peers[peer.URI]
		_, duplicateKey := keys[peer.SPKISHA256]
		if !ownerhttp.ValidPeerURI(peer.URI) || peer.SPKISHA256 == ([sha256.Size]byte{}) || duplicateURI || duplicateKey {
			return nil, errInvalidConfig
		}
		peers[peer.URI], keys[peer.SPKISHA256] = peer, struct{}{}
	}
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	config.Peers = nil
	return &routeOwnerHandler{config: config, peers: peers}, nil
}

func (h *routeOwnerHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	start := time.Now()
	if r.URL.RequestURI() != RoutePath {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	peer, ok := h.peer(r.TLS, start)
	if !ok || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values("X-Vault-Token")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(r.Header.Values("Content-Type")) != 1 || err != nil || contentType != "application/json" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), start.Add(h.config.Timeout))
	defer cancel()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPacketBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	case ctx.Err() != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	case err != nil:
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	request, actor, queries, ok := decodeRouteOwnerRequest(raw, h.config.InstallationID)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	h.serveDeclarations(ctx, w, r, request, RouteRequest{
		InstallationID: h.config.InstallationID, RequestID: request.RequestID, Peer: peer,
		Actor: actor, Queries: queries,
	})
}

func (h *routeOwnerHandler) peer(state *tls.ConnectionState, now time.Time) (RouteOwnerPeer, bool) {
	if state == nil || state.Version < tls.VersionTLS12 || !ownerhttp.PeerValidAt(*state, now) {
		return RouteOwnerPeer{}, false
	}
	leaf := state.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return RouteOwnerPeer{}, false
	}
	peer, found := h.peers[leaf.URIs[0].String()]
	return peer, found && ownerhttp.MatchesPeerURI(leaf, peer.URI) &&
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == peer.SPKISHA256
}

func decodeRouteOwnerRequest(raw []byte, installation string) (wireRequest[routeSelector], access.Actor, []service.RouteQuery, bool) {
	var envelope struct {
		Version   int               `json:"version"`
		RequestID string            `json:"requestId"`
		Scope     wireScope         `json:"scope"`
		Items     []json.RawMessage `json:"items"`
	}
	if !utf8.Valid(raw) || exactObject(raw, &envelope, []string{"version", "requestId", "scope", "items"}) != nil ||
		envelope.Version != wireVersion || !jwsv1.ValidJTI(envelope.RequestID) || len(envelope.Items) == 0 || len(envelope.Items) > maxRouteItems {
		return wireRequest[routeSelector]{}, access.Actor{}, nil, false
	}
	scope := envelope.Scope
	address := store.Address(scope.Address)
	a := scope.Actor
	expiresAt, err := time.Parse(time.RFC3339, a.ExpiresAt)
	actor := access.Actor{SubjectID: a.SubjectID, ClientID: a.ClientID, AccountID: a.AccountID, Level: a.ACRLevel, ExpiresAt: expiresAt}
	if err != nil || expiresAt.UTC().Format(time.RFC3339) != a.ExpiresAt || scope.InstallationID != installation ||
		!validAddress(address) || !validRPC(scope.RPC) || !validActor(actor) {
		return wireRequest[routeSelector]{}, access.Actor{}, nil, false
	}
	request := wireRequest[routeSelector]{
		Version: envelope.Version, RequestID: envelope.RequestID, Scope: scope,
		Items: make([]wireItem[routeSelector], len(envelope.Items)),
	}
	queries := make([]service.RouteQuery, len(request.Items))
	seen := make(map[string]struct{}, len(request.Items))
	for i, rawItem := range envelope.Items {
		item := &request.Items[i]
		if exactObject(rawItem, item, []string{"itemId", "selector"}) != nil {
			return wireRequest[routeSelector]{}, access.Actor{}, nil, false
		}
		s := item.Selector
		canonical, err := makeWireItem(s)
		_, duplicate := seen[item.ItemID]
		if duplicate || err != nil || canonical.ItemID != item.ItemID || !componentID.MatchString(s.ComponentID) ||
			!opaqueID.MatchString(s.RouteID) || !opaqueID.MatchString(s.RouteVersion) {
			return wireRequest[routeSelector]{}, access.Actor{}, nil, false
		}
		seen[item.ItemID] = struct{}{}
		queries[i] = service.RouteQuery{Address: address, RPC: scope.RPC, ComponentID: s.ComponentID, RouteID: s.RouteID, RouteVersion: s.RouteVersion}
	}
	return request, actor, queries, true
}

func (h *routeOwnerHandler) serveDeclarations(ctx context.Context, w http.ResponseWriter, r *http.Request,
	request wireRequest[routeSelector], check RouteRequest,
) {
	actorCtx, cancel := context.WithDeadline(ctx, check.Actor.ExpiresAt)
	defer cancel()
	states, batchResult := h.decide(actorCtx, check)
	reply := wireResponse[routeSelector]{
		Version: request.Version, RequestID: request.RequestID, Scope: request.Scope,
		Items: make([]wireResult[routeSelector], len(request.Items)),
	}
	for i, item := range request.Items {
		result := wireResult[routeSelector]{wireItem: item, Result: batchResult}
		if batchResult == "" {
			result.Result = missingOrMismatch
			if states[i].State == RouteAdmitted {
				result.Result = confirmed
				result.HTTPS, result.WebCompatible = new(true), new(true)
			}
		}
		reply.Items[i] = result
	}
	encoded, err := json.Marshal(reply)
	now := time.Now()
	_, peerValid := h.peer(r.TLS, now)
	if err != nil || len(encoded) > maxPacketBytes || ctx.Err() != nil || !peerValid ||
		(batchResult != actorUnauthenticated && !now.Before(check.Actor.ExpiresAt)) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(encoded)
}

func (h *routeOwnerHandler) decide(ctx context.Context, check RouteRequest) ([]RouteProbeResult, string) {
	address := check.Queries[0].Address
	if !time.Now().Before(check.Actor.ExpiresAt) {
		return nil, actorUnauthenticated
	}
	if check.Actor.AccountID != "" && check.Actor.AccountID != address.AccountID {
		return nil, missingOrMismatch
	}
	if result := h.authorize(ctx, check.Actor, address.EnvironmentID); result != "" {
		return nil, result
	}
	probeRequest := check
	probeRequest.Queries = slices.Clone(check.Queries)
	states, err := h.config.Probe(ctx, probeRequest)
	if !time.Now().Before(check.Actor.ExpiresAt) {
		return nil, actorUnauthenticated
	}
	if err != nil || ctx.Err() != nil || len(states) != len(check.Queries) {
		return nil, unavailable
	}
	var confirmedRoute bool
	for i, state := range states {
		if state.Query != check.Queries[i] || (state.State != RouteAdmitted && state.State != RouteRejected) {
			return nil, unavailable
		}
		confirmedRoute = confirmedRoute || state.State == RouteAdmitted
	}
	if confirmedRoute {
		if result := h.authorize(ctx, check.Actor, address.EnvironmentID); result != "" {
			return nil, result
		}
	}
	return states, ""
}

func (h *routeOwnerHandler) authorize(ctx context.Context, actor access.Actor, environment string) string {
	if ctx.Err() != nil {
		if !time.Now().Before(actor.ExpiresAt) {
			return actorUnauthenticated
		}
		return unavailable
	}
	allowed, err := h.config.AuthorizeSubject(ctx, actor.SubjectID, "iori_environment:"+environment, "v_writespec")
	switch {
	case errors.Is(err, access.ErrUnauthenticated), !time.Now().Before(actor.ExpiresAt):
		return actorUnauthenticated
	case err != nil || ctx.Err() != nil:
		return unavailable
	case !allowed:
		return missingOrMismatch
	default:
		return ""
	}
}
