// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package vaultpath admits exact Vault KV operations on the protected OAuth route.
package vaultpath

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

var (
	errRouteConfig = errors.New("invalid protected Vault route configuration")
	errReplay      = errors.New("protected Vault operation already consumed")
	errIAMDenied   = errors.New("Kaname denied the exact Vault operation")
)

// Authority verifies a direct-audience Kaname credential and its exact IAM rights.
type Authority interface {
	access.Authority
	Issuer() string
	Audience() string
	WithOriginalCredential(context.Context, access.Actor, [sha256.Size]byte,
		func(context.Context) error, func(context.Context, []byte) error) error
}

type ProofVerifier interface {
	Endpoint() vaultkv.Endpoint
	Verify(time.Time, string, vaultgrant.ProtectedToken, vaultgrant.ProtectedProofRequest) (vaultgrant.VerifiedProtectedProof, error)
}

type ProjectionReader interface {
	ReadApplied(context.Context, vaultgrant.Scope, string) (vaultgrant.AppliedProjection, error)
}

type AttemptConsumer interface {
	Consume(context.Context, string, time.Time) (bool, error)
}

// Config pins the caller, upstream Vault endpoint and request budget.
type Config struct {
	Endpoint  vaultkv.Endpoint
	CallerURI string
	RootCAs   *x509.CertPool
	Timeout   time.Duration
	OpenBao   *OpenBaoInline
	// WorkloadTiming is used only by the workload Guard handler.
	WorkloadTiming *guardtiming.Sink
}

type Handler struct {
	config     Config
	origin     url.URL
	authority  Authority
	verifier   ProofVerifier
	projection ProjectionReader
	attempts   AttemptConsumer
	upstream   *http.Client
}

var (
	_ http.Handler     = (*Handler)(nil)
	_ Authority        = (*access.DirectKaname)(nil)
	_ ProofVerifier    = (*vaultgrant.ProtectedProofVerifier)(nil)
	_ ProjectionReader = (*vaultgrant.ProtectedProjectionOwner)(nil)
	_ AttemptConsumer  = (*vaultgrant.AttemptStore)(nil)
)

// NewHandler installs the protected route. Its listener must verify client
// certificates against the approved caller CA before accepting HTTP requests.
func NewHandler(cfg Config, authority Authority, verifier ProofVerifier, projection ProjectionReader,
	attempts AttemptConsumer) (*Handler, error) {
	inline, ok := cfg.OpenBao.pinned()
	if !ok || cfg.Endpoint.AuthMode != vaultkv.AuthProtectedOAuth || cfg.Endpoint.Validate() != nil ||
		!ownerhttp.ValidPeerURI(cfg.CallerURI) || cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) ||
		cfg.Timeout <= 0 || cfg.Timeout > vaultkv.MaxOperationTime ||
		!concrete(authority) || !concrete(verifier) || !concrete(projection) || !concrete(attempts) ||
		authority.Issuer() == "" || authority.Audience() == "" || verifier.Endpoint() != cfg.Endpoint {
		return nil, errRouteConfig
	}
	origin, err := url.Parse(cfg.Endpoint.Origin)
	if err != nil {
		return nil, errRouteConfig
	}
	cfg.OpenBao = inline
	return &Handler{
		config: cfg, origin: *origin, authority: authority, verifier: verifier,
		projection: projection, attempts: attempts, upstream: upstreamClient(cfg.Timeout, cfg.RootCAs),
	}, nil
}

func concrete(value any) bool {
	switch v := reflect.ValueOf(value); v.Kind() {
	case reflect.Invalid:
		return false
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return !v.IsNil()
	default:
		return true
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !h.validCaller(r.TLS) {
		respondError(w, http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.config.Timeout)
	defer cancel()
	route, operation, status := h.observeRoute(r)
	if status != 0 {
		if status == http.StatusMethodNotAllowed {
			w.Header().Set("Allow", "GET, POST")
		}
		respondError(w, status)
		return
	}
	rawToken, ok := readToken(r.Header)
	if !ok {
		respondError(w, http.StatusUnauthorized)
		return
	}
	rawProof, ok := singleCompact(r.Header.Values(ProofHeader), MaxProofBytes)
	if !ok {
		respondError(w, http.StatusForbidden)
		return
	}
	actor, err := h.authority.Authenticate(ctx, rawToken)
	if err != nil {
		respondError(w, failureStatus(err))
		return
	}
	deadline, _ := ctx.Deadline()
	if err := http.NewResponseController(w).SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		respondError(w, http.StatusServiceUnavailable)
		return
	}
	body, status := readOperationBody(w, r)
	defer clear(body)
	if ctx.Err() != nil {
		respondError(w, http.StatusServiceUnavailable)
		return
	}
	if status != 0 {
		respondError(w, status)
		return
	}
	digest := sha256.Sum256([]byte(rawToken))
	token := vaultgrant.ProtectedToken{
		Actor: actor, Issuer: h.authority.Issuer(), Audience: h.authority.Audience(), Digest: digest,
	}
	proof, err := h.verifier.Verify(time.Now(), rawProof, token, vaultgrant.ProtectedProofRequest{
		Route: route, Namespace: h.config.Endpoint.Namespace, Body: body,
	})
	if err != nil || !jwsv1.ValidJTI(proof.Scope.AttemptID) || len(proof.Scope.Authorizations) == 0 ||
		proof.Scope.Operation != operation || !time.Now().Before(proof.ExpiresAt) {
		respondError(w, http.StatusForbidden)
		return
	}
	ctx, finish := context.WithDeadline(ctx, proof.ExpiresAt)
	defer finish()
	reply, err := h.execute(ctx, r.TLS, actor, digest, rawProof, proof, route, body)
	defer clear(reply.Body)
	if ctx.Err() != nil || !time.Now().Before(proof.ExpiresAt) {
		respondError(w, http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		if errors.Is(err, errIAMDenied) {
			w.Header().Set(DeniedAttemptHeader, proof.Scope.AttemptID)
		}
		respondError(w, failureStatus(err))
		return
	}
	if reply.Version != WireVersion || reply.AttemptID != proof.Scope.AttemptID {
		respondError(w, http.StatusServiceUnavailable)
		return
	}
	encoded, err := json.Marshal(reply)
	defer clear(encoded)
	if err != nil || len(encoded) > MaxResponseBytes || ctx.Err() != nil || !time.Now().Before(proof.ExpiresAt) {
		respondError(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(encoded)
}

func (h *Handler) execute(ctx context.Context, peer *tls.ConnectionState, actor access.Actor, digest [sha256.Size]byte,
	rawProof string, proof vaultgrant.VerifiedProtectedProof, route vaultkv.Route, body []byte) (Response, error) {
	started := time.Now()
	step := guardtiming.GuardCredential
	var response Response
	err := h.authority.WithOriginalCredential(ctx, actor, digest, func(ctx context.Context) error {
		step = guardtiming.GuardAuthorization
		for _, check := range proof.Scope.Authorizations {
			allowed, err := h.authority.Check(ctx, actor, check.Object, check.Relation)
			if err != nil {
				return err
			}
			if !allowed {
				return errIAMDenied
			}
		}
		step = guardtiming.GuardProjection
		proofDigest := sha256.Sum256([]byte(rawProof))
		applied, err := h.projection.ReadApplied(ctx, proof.Scope, "sha256:"+hex.EncodeToString(proofDigest[:]))
		if err != nil || applied != proof.Projection || ctx.Err() != nil || !h.validCaller(peer) {
			return vaultkv.ErrUnavailable
		}
		step = guardtiming.GuardConsume
		consumed, err := h.attempts.Consume(ctx, proof.Scope.AttemptID, proof.ExpiresAt)
		if err != nil {
			return vaultkv.ErrUnavailable
		}
		if !consumed {
			return errReplay
		}
		step = guardtiming.GuardHandoff
		return nil
	}, func(ctx context.Context, original []byte) error {
		if ctx.Err() != nil || !time.Now().Before(proof.ExpiresAt) || !h.validCaller(peer) {
			return vaultkv.ErrUnavailable
		}
		if sha256.Sum256(original) != digest {
			return access.ErrUnauthenticated
		}
		step = guardtiming.GuardOpenBao
		status, raw, err := h.forward(ctx, route, proof.Scope.Operation, original, body)
		if err != nil {
			return err
		}
		response = Response{Version: WireVersion, AttemptID: proof.Scope.AttemptID, StatusCode: status, Body: raw}
		return nil
	})
	if err != nil {
		guardtiming.ProtectedFailure(ctx, proof.Scope.Purpose, step, started)
	}
	return response, err
}

func (h *Handler) validCaller(peer *tls.ConnectionState) bool {
	return validCaller(peer, h.config.CallerURI)
}

func validCaller(peer *tls.ConnectionState, callerURI string) bool {
	return peer != nil && ownerhttp.PeerValidAt(*peer, time.Now()) &&
		ownerhttp.MatchesPeerURI(peer.PeerCertificates[0], callerURI)
}

func failureStatus(err error) int {
	switch {
	case errors.Is(err, access.ErrUnauthenticated):
		return http.StatusUnauthorized
	case errors.Is(err, errIAMDenied):
		return http.StatusForbidden
	case errors.Is(err, errReplay):
		return http.StatusConflict
	default:
		return http.StatusServiceUnavailable
	}
}

func respondError(w http.ResponseWriter, status int) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	http.Error(w, http.StatusText(status), status)
}
