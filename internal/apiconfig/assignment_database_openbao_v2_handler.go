// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type assignmentOpenBaoV2GrantConsumer struct {
	purpose      kindidentity.DatabaseCurrentBindingPurpose
	installation string
	server       [sha256.Size]byte
	public       ed25519.PublicKey
	login        func(context.Context, kindidentity.DatabaseCurrentBindingTarget, string, time.Time) (dbordereffect.OpenBaoBindingNativeRequestCredential, error)
	mu           sync.Mutex
	used         map[string]time.Time
}

func newAssignmentOpenBaoV2GrantConsumer(purpose kindidentity.DatabaseCurrentBindingPurpose, installation string, server [sha256.Size]byte,
	public ed25519.PublicKey,
	login func(context.Context, kindidentity.DatabaseCurrentBindingTarget, string, time.Time) (dbordereffect.OpenBaoBindingNativeRequestCredential, error),
) *assignmentOpenBaoV2GrantConsumer {
	return &assignmentOpenBaoV2GrantConsumer{purpose: purpose, installation: installation,
		server: server, public: public, login: login, used: make(map[string]time.Time)}
}

func (s *assignmentOpenBaoV2GrantConsumer) credential(ctx context.Context, grant assignmentOpenBaoV2Grant) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	var none dbordereffect.OpenBaoBindingNativeRequestCredential
	req := grant.Request
	if ctx.Err() != nil || req.Purpose != s.purpose || req.Target.Order.Key.Scope.InstallationID != s.installation ||
		req.Target.ServerSPKI != s.server || !grant.verify(s.public, time.Now()) || !s.consume(req.ID, grant.ExpiresAt) {
		return none, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, grant.ExpiresAt)
	defer cancel()
	result, err := s.login(ctx, req.Target, req.ActorUID, grant.ExpiresAt)
	if err != nil || ctx.Err() != nil || !time.Now().Before(result.ExpiresAt) || result.ExpiresAt.After(grant.ExpiresAt) {
		return none, dborderowner.ErrUnavailable
	}
	return result, nil
}

func (s *assignmentOpenBaoV2GrantConsumer) consume(id string, expires time.Time) bool {
	const limit = 512
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for key, until := range s.used {
		if !now.Before(until) {
			delete(s.used, key)
		}
	}
	if _, seen := s.used[id]; seen || !now.Before(expires) || len(s.used) >= limit {
		return false
	}
	s.used[id] = expires
	return true
}

func assignmentOpenBaoV2AuthorityHandler(uri string, peer [sha256.Size]byte,
	consumer *assignmentOpenBaoV2GrantConsumer, platform *assignmentOpenBaoV2Authority,
) http.Handler {
	slots := make(chan struct{}, 32)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		path := r.URL.RequestURI()
		if path != assignmentOpenBaoV2CredentialPath &&
			(platform == nil || path != assignmentOpenBaoV2AuthorizePath && path != assignmentOpenBaoV2RevalidatePath && path != assignmentOpenBaoV2LeasePath) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !databaseOwnerPeerIdentity(uri, peer, r.TLS) || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), dborderowner.DatabaseProviderProbeLifetime)
		defer cancel()
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, assignmentOpenBaoV2PortLimit))
		defer clear(raw)
		if err != nil || len(r.Trailer) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		response, err := dispatchAssignmentOpenBaoV2Authority(ctx, path, raw, consumer, platform)
		switch {
		case errors.Is(err, dborderowner.ErrInvalid):
			w.WriteHeader(http.StatusBadRequest)
			return
		case errors.Is(err, dborderowner.ErrDenied):
			w.WriteHeader(http.StatusForbidden)
			return
		case err != nil || ctx.Err() != nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()):
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, err := json.Marshal(response)
		defer clear(body)
		if err != nil || len(body) > assignmentOpenBaoV2PortLimit {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}

func dispatchAssignmentOpenBaoV2Authority(ctx context.Context, path string, raw []byte,
	consumer *assignmentOpenBaoV2GrantConsumer, platform *assignmentOpenBaoV2Authority,
) (any, error) {
	switch path {
	case assignmentOpenBaoV2CredentialPath:
		var grant assignmentOpenBaoV2Grant
		if decodeStrictJSON(raw, &grant, "OpenBao V2 grant") == nil {
			return consumer.credential(ctx, grant)
		}
	case assignmentOpenBaoV2AuthorizePath:
		var request assignmentOpenBaoV2GrantRequest
		if decodeStrictJSON(raw, &request, "OpenBao V2 grant request") == nil {
			return platform.authorize(ctx, request)
		}
	case assignmentOpenBaoV2RevalidatePath:
		var grant assignmentOpenBaoV2Grant
		if decodeStrictJSON(raw, &grant, "OpenBao V2 grant") == nil {
			return platform.revalidate(ctx, grant)
		}
	case assignmentOpenBaoV2LeasePath:
		var request assignmentOpenBaoV2LeaseRequest
		if decodeStrictJSON(raw, &request, "OpenBao V2 lease request") == nil {
			return platform.signLease(ctx, request)
		}
	}
	return nil, dborderowner.ErrInvalid
}
