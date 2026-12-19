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
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// DatabaseOwnerRole identifies the enrolled use of an mTLS certificate.
type DatabaseOwnerRole string

const (
	DatabaseDeclarationRole DatabaseOwnerRole = "declaration"
	DatabaseProvisionerRole DatabaseOwnerRole = "workload-provisioner"
	DatabaseVerifierRole    DatabaseOwnerRole = "workload-verifier"
)

type DatabaseOwnerPeer struct {
	URI        string
	SPKISHA256 [sha256.Size]byte
	Role       DatabaseOwnerRole
}

// DatabaseDeclarationActor is the original-actor assertion forwarded by the
// enrolled Iori caller. It does not contain or confer possession of its bearer.
type DatabaseDeclarationActor struct {
	SubjectID string
	ClientID  string
	AccountID string
	ACRLevel  int
	ExpiresAt time.Time
}

type DatabaseDeclarationCheck struct {
	InstallationID string
	Peer           DatabaseOwnerPeer
	Actor          DatabaseDeclarationActor
	Queries        []service.BindingQuery
}

// DatabaseDeclarationAuthority uses the live binding registry and current
// original-subject authorization for the exact Environment, RPC, logical
// version and key. Results must cover every input query once in input order.
// False means a definitive denial, absence or mismatch. An uncertain batch
// returns an error. ErrUnauthenticated is reserved for proven actor rejection.
type DatabaseDeclarationAuthority interface {
	CheckDatabaseDeclarations(context.Context, DatabaseDeclarationCheck) ([]service.BindingResult, error)
}

type DatabaseWorkloadCheck struct {
	Peer  DatabaseOwnerPeer
	Query DatabaseWorkloadQuery
}

// DatabaseWorkloadObservation binds a fresh registry and authorization read.
// Nil Bindings means a definitive denial for the whole batch. A nonnil set
// includes one binding per selector. ExpiresAt bounds the underlying evidence.
type DatabaseWorkloadObservation struct {
	MeasuredAt time.Time
	ExpiresAt  time.Time
	Bindings   []DatabaseWorkloadBinding
}

// DatabaseWorkloadAuthority independently verifies the exact scope, workload
// identity and complete selector set before reading the live registry. A
// sealed read requires approved delivery material. A preparation read
// requires a provisioner peer and an accepted declaration with live grants.
type DatabaseWorkloadAuthority interface {
	ReadApprovedDatabaseBindings(context.Context, DatabaseWorkloadCheck) (DatabaseWorkloadObservation, error)
}

type DatabaseOwnerConfig struct {
	InstallationID string
	Peers          []DatabaseOwnerPeer
	Timeout        time.Duration
	Declaration    DatabaseDeclarationAuthority
	Offers         DatabaseOfferAuthority
	Workload       DatabaseWorkloadAuthority
	Vault          vaultkv.Endpoint
	Mounts         []string
	// EnvironmentScoped requires the installed Environment's derived OpenBao
	// namespace and enrollment. Vault still pins the primary workload endpoint.
	EnvironmentScoped bool
}

type databaseOwnerHandler struct {
	config DatabaseOwnerConfig
	peers  map[string]DatabaseOwnerPeer
}

// NewDatabaseOwnerHandler serves the existing external database metadata
// protocols. Install it on a listener requiring verified client certificates.
// The listener must bound header and body read time on the network.
// The respective authorities supply live registry, issuer and approval checks.
func NewDatabaseOwnerHandler(config DatabaseOwnerConfig) (http.Handler, error) {
	if !installationID.MatchString(config.InstallationID) || len(config.Peers) == 0 ||
		config.Timeout < 0 || config.Timeout > maxTimeout {
		return nil, errInvalidConfig
	}
	peers := make(map[string]DatabaseOwnerPeer, len(config.Peers))
	keys := make(map[[sha256.Size]byte]struct{}, len(config.Peers))
	var declaration, workload bool
	for _, peer := range config.Peers {
		_, duplicateURI := peers[peer.URI]
		_, duplicateKey := keys[peer.SPKISHA256]
		if !ownerhttp.ValidPeerURI(peer.URI) || peer.SPKISHA256 == ([sha256.Size]byte{}) || duplicateURI || duplicateKey {
			return nil, errInvalidConfig
		}
		switch peer.Role {
		case DatabaseDeclarationRole:
			declaration = true
		case DatabaseProvisionerRole, DatabaseVerifierRole:
			workload = true
		default:
			return nil, errInvalidConfig
		}
		peers[peer.URI], keys[peer.SPKISHA256] = peer, struct{}{}
	}
	if declaration != (config.Declaration != nil) || workload != (config.Workload != nil) ||
		(config.Offers != nil && config.Declaration == nil) {
		return nil, errInvalidConfig
	}
	if workload {
		origin, err := ioriclient.NormalizeOrigin(config.Vault.Origin)
		if err != nil || origin != config.Vault.Origin || config.Vault.AuthMode != vaultkv.AuthProtectedOAuth ||
			config.Vault.Validate() != nil || len(config.Mounts) == 0 ||
			!workloaddelivery.ValidDatabaseMounts(config.Vault, config.Mounts) {
			return nil, errInvalidConfig
		}
	} else if config.Vault != (vaultkv.Endpoint{}) || len(config.Mounts) != 0 || config.EnvironmentScoped {
		return nil, errInvalidConfig
	}
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	config.Mounts = slices.Clone(config.Mounts)
	config.Peers = nil
	return &databaseOwnerHandler{config: config, peers: peers}, nil
}

func (h *databaseOwnerHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	start := time.Now()
	path := r.URL.RequestURI()
	if path != DatabasePath && path != DatabaseWorkloadPath {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	peer, ok := h.peer(r.TLS, path, start)
	if !ok || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 || len(r.Header.Values("Cookie")) != 0 {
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
	timeout, limit := h.config.Timeout, int64(maxPacketBytes)
	if path == DatabaseWorkloadPath {
		timeout = min(timeout, databaseWorkloadBudget)
		limit = databaseWorkloadRequestMax
	}
	ctx, cancel := context.WithDeadline(r.Context(), start.Add(timeout))
	defer cancel()

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var oversized *http.MaxBytesError
		switch {
		case errors.As(err, &oversized):
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		case ctx.Err() != nil:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	if ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if path == DatabasePath {
		if h.tryServeDatabaseOffer(ctx, w, r, peer, raw) {
			return
		}
		h.serveDeclarations(ctx, w, r, peer, raw)
		return
	}
	h.serveWorkload(ctx, w, r, peer, raw, start)
}

func (h *databaseOwnerHandler) peer(state *tls.ConnectionState, path string, now time.Time) (DatabaseOwnerPeer, bool) {
	if state == nil || state.Version < tls.VersionTLS12 ||
		(path == DatabaseWorkloadPath && state.Version != tls.VersionTLS13) || !ownerhttp.PeerValidAt(*state, now) {
		return DatabaseOwnerPeer{}, false
	}
	leaf := state.PeerCertificates[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return DatabaseOwnerPeer{}, false
	}
	peer, found := h.peers[leaf.URIs[0].String()]
	if !found || !ownerhttp.MatchesPeerURI(leaf, peer.URI) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != peer.SPKISHA256 ||
		(path == DatabasePath) != (peer.Role == DatabaseDeclarationRole) {
		return DatabaseOwnerPeer{}, false
	}
	return peer, true
}

func (h *databaseOwnerHandler) writeReply(ctx context.Context, w http.ResponseWriter, r *http.Request, raw []byte, expiresAt time.Time) {
	now := time.Now()
	_, allowed := h.peer(r.TLS, r.URL.RequestURI(), now)
	if ctx.Err() != nil || !allowed || (!expiresAt.IsZero() && !now.Before(expiresAt)) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

type databaseDeclarationRequest struct {
	Version   int               `json:"version"`
	RequestID string            `json:"requestId"`
	Scope     wireScope         `json:"scope"`
	Items     []json.RawMessage `json:"items"`
}

func decodeDatabaseDeclaration(raw []byte, installation string) (databaseDeclarationRequest, DatabaseDeclarationActor,
	[]wireItem[databaseSelector], []service.BindingQuery, bool,
) {
	var request databaseDeclarationRequest
	if !utf8.Valid(raw) || exactObject(raw, &request, []string{"version", "requestId", "scope", "items"}) != nil ||
		request.Version != wireVersion || !jwsv1.ValidJTI(request.RequestID) || len(request.Items) == 0 || len(request.Items) > maxBindingItems {
		return request, DatabaseDeclarationActor{}, nil, nil, false
	}
	scope := request.Scope
	address := store.Address(scope.Address)
	a := scope.Actor
	expiresAt, err := time.Parse(time.RFC3339, a.ExpiresAt)
	if err != nil || expiresAt.UTC().Format(time.RFC3339) != a.ExpiresAt || scope.InstallationID != installation ||
		!validAddress(address) || !validRPC(scope.RPC) || (a.AccountID != "" && a.AccountID != address.AccountID) ||
		!validActor(access.Actor{SubjectID: a.SubjectID, ClientID: a.ClientID, AccountID: a.AccountID, Level: a.ACRLevel, ExpiresAt: expiresAt}) {
		return request, DatabaseDeclarationActor{}, nil, nil, false
	}

	items := make([]wireItem[databaseSelector], len(request.Items))
	queries := make([]service.BindingQuery, len(request.Items))
	seen := make(map[[2]string]struct{}, len(items))
	for i, rawItem := range request.Items {
		var item wireItem[databaseSelector]
		if exactObject(rawItem, &item, []string{"itemId", "selector"}) != nil {
			return request, DatabaseDeclarationActor{}, nil, nil, false
		}
		s := item.Selector
		slot := [2]string{s.ComponentID, s.EnvName}
		canonical, err := makeWireItem(s)
		_, duplicate := seen[slot]
		if duplicate || err != nil || canonical.ItemID != item.ItemID || s.Kind != "database" || !componentID.MatchString(s.ComponentID) ||
			!envName.MatchString(s.EnvName) || !opaqueID.MatchString(s.SourceID) || !opaqueID.MatchString(s.Version) || !opaqueID.MatchString(s.Key) {
			return request, DatabaseDeclarationActor{}, nil, nil, false
		}
		seen[slot] = struct{}{}
		items[i] = item
		queries[i] = service.BindingQuery{Address: address, RPC: scope.RPC, ComponentID: s.ComponentID, Kind: s.Kind,
			EnvName: s.EnvName, SourceID: s.SourceID, Version: s.Version, Key: s.Key}
	}
	return request, DatabaseDeclarationActor{SubjectID: a.SubjectID, ClientID: a.ClientID, AccountID: a.AccountID,
		ACRLevel: a.ACRLevel, ExpiresAt: expiresAt}, items, queries, true
}

func (h *databaseOwnerHandler) serveDeclarations(ctx context.Context, w http.ResponseWriter, r *http.Request,
	peer DatabaseOwnerPeer, raw []byte,
) {
	request, actor, items, queries, ok := decodeDatabaseDeclaration(raw, h.config.InstallationID)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var decisions []service.BindingResult
	batchResult := actorUnauthenticated
	if time.Now().Before(actor.ExpiresAt) {
		actorCtx, cancel := context.WithDeadline(ctx, actor.ExpiresAt)
		var err error
		decisions, err = h.config.Declaration.CheckDatabaseDeclarations(actorCtx, DatabaseDeclarationCheck{
			InstallationID: h.config.InstallationID, Peer: peer, Actor: actor, Queries: slices.Clone(queries),
		})
		cancel()
		switch {
		case errors.Is(err, access.ErrUnauthenticated), !time.Now().Before(actor.ExpiresAt):
		case err != nil || len(decisions) != len(queries):
			batchResult = unavailable
		default:
			batchResult = ""
			for i, decision := range decisions {
				if decision.Query != queries[i] {
					batchResult = unavailable
					break
				}
			}
		}
	}
	reply := wireResponse[databaseSelector]{
		Version: request.Version, RequestID: request.RequestID, Scope: request.Scope, Items: make([]wireResult[databaseSelector], len(items)),
	}
	for i, item := range items {
		result := batchResult
		if result == "" {
			result = missingOrMismatch
			if decisions[i].Available {
				result = confirmed
			}
		}
		reply.Items[i] = wireResult[databaseSelector]{wireItem: item, Result: result}
	}
	encoded, err := json.Marshal(reply)
	if err != nil || len(encoded) > maxPacketBytes {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var expiresAt time.Time
	if batchResult == "" {
		expiresAt = actor.ExpiresAt
	}
	h.writeReply(ctx, w, r, encoded, expiresAt)
}

func (h *databaseOwnerHandler) serveWorkload(ctx context.Context, w http.ResponseWriter, r *http.Request,
	peer DatabaseOwnerPeer, raw []byte, start time.Time,
) {
	var request databaseWorkloadRequest
	if !jwsv1.DecodeCanonical(raw, &request) || request.Version != databaseWorkloadVersion || !jwsv1.ValidJTI(request.RequestID) ||
		!acceptsDatabaseWorkloadBindings(request.Query, h.config.InstallationID, h.config.Vault.Namespace) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	query := request.Query
	if query.Preparing() && peer.Role != DatabaseProvisionerRole {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	query.Selectors = slices.Clone(query.Selectors)
	observation, err := h.config.Workload.ReadApprovedDatabaseBindings(ctx, DatabaseWorkloadCheck{Peer: peer, Query: query})
	readAt := time.Now().UTC()
	if err != nil || ctx.Err() != nil || observation.MeasuredAt.Before(start) || observation.MeasuredAt.After(readAt) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	measuredAt := observation.MeasuredAt.UTC()
	expiresAt := minTime(observation.ExpiresAt.UTC(), measuredAt.Add(databaseWorkloadTTL))
	if !readAt.Before(expiresAt) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	items, valid := h.workloadReplyItems(request.Query, observation.Bindings)
	if !valid {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	reply := databaseWorkloadResponse{
		Version: request.Version, RequestID: request.RequestID, RequestDigest: databaseWorkloadDigest(raw),
		MeasuredAt: measuredAt, ReadAt: readAt, ExpiresAt: expiresAt, Items: items,
	}
	encoded, err := encodeDatabaseWorkload(reply)
	if err != nil || len(encoded) > databaseWorkloadResponseMax {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	h.writeReply(ctx, w, r, encoded, expiresAt)
}

func (h *databaseOwnerHandler) workloadReplyItems(query DatabaseWorkloadQuery, bindings []DatabaseWorkloadBinding) ([]databaseWorkloadItem, bool) {
	selectors := query.Selectors
	items := make([]databaseWorkloadItem, len(selectors))
	if bindings == nil {
		for i, selector := range selectors {
			items[i] = databaseWorkloadItem{Selector: selector, Result: missingOrMismatch}
		}
		return items, true
	}
	if len(bindings) != len(items) {
		return nil, false
	}
	for i, binding := range bindings {
		if binding.Selector != selectors[i] ||
			!binding.validForWorkload(h.config.Vault, h.config.Mounts, query.Scope, h.config.EnvironmentScoped) {
			return nil, false
		}
		wire := &databaseWorkloadBinding{
			Vault: databaseWorkloadVault(binding.Vault), Reference: binding.Reference, SourceRevision: binding.SourceRevision, SourceDigest: binding.SourceDigest,
		}
		if h.config.EnvironmentScoped {
			wire.Enrollment = &binding.Enrollment
		}
		items[i] = databaseWorkloadItem{Selector: binding.Selector, Result: confirmed, Binding: wire}
	}
	return items, true
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
