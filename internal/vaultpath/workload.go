// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/guardtiming"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// WorkloadProofVerifier verifies only pod-bound workload reads. The CRUD route
// has its own trust configuration and proof type.
type WorkloadProofVerifier interface {
	Endpoint() vaultkv.Endpoint
	Verify(time.Time, string, vaultgrant.ProtectedToken) (workloadgrant.Request, error)
}

// WorkloadProjectionReader independently confirms the live Pod and approved
// plan, the active placement and applied ACL, and the exact reference and keys.
// A confirmed mismatch returns false. Missing evidence returns an error.
type WorkloadProjectionReader interface {
	ConfirmWorkloadRead(context.Context, workloadgrant.Request, string) (bool, error)
}

// ScopedWorkloadProjectionReader receives the original compact proof after the
// guard matches it to the authenticated OAuth credential and exact Vault read.
// The checked request stays in-process. The coordinator's opening request
// carries only the signed proof.
type ScopedWorkloadProjectionReader interface {
	ConfirmScopedWorkloadRead(context.Context, workloadgrant.Request, string) (bool, error)
}

// WorkloadHandler admits one exact version read on a listener that requires the
// configured delivery owner's mTLS identity.
type WorkloadHandler struct {
	config   Config
	origin   url.URL
	access   workloadAccess
	native   *nativeWorkloadAccess
	database DatabaseReadAuthority
	verifier WorkloadProofVerifier
	attempts AttemptConsumer
	upstream *http.Client
}

type workloadAccess struct {
	authority   Authority
	confirmRead func(context.Context, workloadgrant.Request, string) (bool, error)
}

func NewWorkloadHandler(cfg Config, authority Authority, verifier WorkloadProofVerifier, projection WorkloadProjectionReader,
	attempts AttemptConsumer) (*WorkloadHandler, error) {
	if !concrete(projection) {
		return nil, errRouteConfig
	}
	return newFixedWorkloadHandler(cfg, authority, verifier, func(ctx context.Context, req workloadgrant.Request, proof string) (bool, error) {
		digest := sha256.Sum256([]byte(proof))
		req.Keys = slices.Clone(req.Keys)
		req.DatabaseBindingDigests = slices.Clone(req.DatabaseBindingDigests)
		return projection.ConfirmWorkloadRead(ctx, req, "sha256:"+hex.EncodeToString(digest[:]))
	}, attempts)
}

// NewScopedWorkloadHandler installs the scoped observation capability used by
// this route. Consume and Vault access require a successful scoped observation.
func NewScopedWorkloadHandler(cfg Config, authority Authority, verifier WorkloadProofVerifier, projection ScopedWorkloadProjectionReader,
	attempts AttemptConsumer) (*WorkloadHandler, error) {
	if !concrete(projection) {
		return nil, errRouteConfig
	}
	return newFixedWorkloadHandler(cfg, authority, verifier, func(ctx context.Context, req workloadgrant.Request, proof string) (bool, error) {
		req.Keys = slices.Clone(req.Keys)
		req.DatabaseBindingDigests = slices.Clone(req.DatabaseBindingDigests)
		return projection.ConfirmScopedWorkloadRead(ctx, req, proof)
	}, attempts)
}

func newFixedWorkloadHandler(cfg Config, authority Authority, verifier WorkloadProofVerifier,
	confirmRead func(context.Context, workloadgrant.Request, string) (bool, error), attempts AttemptConsumer,
) (*WorkloadHandler, error) {
	if !validWorkloadAuthority(authority) {
		return nil, errRouteConfig
	}
	handler, err := newWorkloadHandler(cfg, verifier, attempts)
	if err != nil {
		return nil, err
	}
	handler.access = workloadAccess{authority: authority, confirmRead: confirmRead}
	return handler, nil
}

func validWorkloadAuthority(authority Authority) bool {
	return concrete(authority) && authority.Issuer() != "" && authority.Audience() != ""
}

func newWorkloadHandler(cfg Config, verifier WorkloadProofVerifier, attempts AttemptConsumer) (*WorkloadHandler, error) {
	inline, ok := cfg.OpenBao.pinned()
	if !ok || cfg.Endpoint.AuthMode != vaultkv.AuthProtectedOAuth || cfg.Endpoint.Validate() != nil ||
		!ownerhttp.ValidPeerURI(cfg.CallerURI) || cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) ||
		cfg.Timeout <= 0 || cfg.Timeout > vaultkv.MaxOperationTime ||
		!concrete(verifier) || !concrete(attempts) || verifier.Endpoint() != cfg.Endpoint {
		return nil, errRouteConfig
	}
	origin, err := url.Parse(cfg.Endpoint.Origin)
	if err != nil {
		return nil, errRouteConfig
	}
	cfg.OpenBao = inline
	return &WorkloadHandler{config: cfg, origin: *origin, verifier: verifier,
		attempts: attempts, upstream: upstreamClient(cfg.Timeout, cfg.RootCAs)}, nil
}

type workloadReceipt struct {
	Version      int      `json:"version"`
	AttemptID    string   `json:"attemptId"`
	VaultVersion string   `json:"vaultVersion"`
	Values       []string `json:"values"`
}

func (h *WorkloadHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, timing := h.config.WorkloadTiming.Start(r.Context())
	method := http.MethodGet
	if h.native != nil {
		method = http.MethodPost
		if http.NewResponseController(w).EnableFullDuplex() != nil {
			timing.Finish(guardtiming.Unavailable)
			respondError(w, http.StatusServiceUnavailable)
			return
		}
	}
	reject := func(status int) {
		if h.native != nil {
			_ = http.NewResponseController(w).SetReadDeadline(time.Now())
		}
		if timing != nil {
			timing.Finish(workloadGuardOutcome(status, ctx.Err()))
		}
		respondError(w, status)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !validCaller(r.TLS, h.config.CallerURI) {
		reject(http.StatusForbidden)
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		reject(http.StatusMethodNotAllowed)
		return
	}
	if !h.validRequest(r) {
		reject(http.StatusBadRequest)
		return
	}
	original, ok := readToken(r.Header)
	if !ok {
		reject(http.StatusUnauthorized)
		return
	}
	compact, ok := singleCompact(r.Header.Values(ProofHeader), workloadgrant.MaxProofBytes)
	if !ok {
		reject(http.StatusForbidden)
		return
	}
	budget := h.config.Timeout
	if h.native != nil {
		budget = NativeWorkloadTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	selected := h.access
	if h.native != nil {
		admission, err := h.admitNative(ctx, w, r, original, compact)
		if admission.close != nil {
			defer admission.close()
		}
		if err != nil || ctx.Err() != nil {
			reject(failureStatus(err))
			return
		}
		selected, compact = admission.access, admission.proof
		var finish context.CancelFunc
		ctx, finish = context.WithDeadline(ctx, admission.deadline)
		defer finish()
	}
	guardtiming.Enter(ctx, guardtiming.Authenticate)
	actor, err := selected.authority.Authenticate(ctx, original)
	if err != nil {
		reject(failureStatus(err))
		return
	}
	guardtiming.Enter(ctx, guardtiming.Proof)
	digest := sha256.Sum256([]byte(original))
	req, err := h.verifier.Verify(time.Now(), compact, vaultgrant.ProtectedToken{Actor: actor,
		Issuer: selected.authority.Issuer(), Audience: selected.authority.Audience(), Digest: digest})
	route, matches := h.matchRead(r, req.Endpoint, req.Reference, req.AttemptID, req.Deadline)
	if err != nil || !matches || !h.matchesBindingProof(req.Reference, req.DatabaseBindingDigests) {
		reject(http.StatusForbidden)
		return
	}
	ctx, finish := context.WithDeadline(ctx, req.Deadline)
	defer finish()
	values, expires, err := h.read(ctx, r, selected, req, route, compact, actor, digest)
	defer clear(values)
	if err != nil || ctx.Err() != nil {
		reject(failureStatus(err))
		return
	}
	guardtiming.Enter(ctx, guardtiming.Response)
	raw, err := json.Marshal(workloadReceipt{Version: WireVersion, AttemptID: req.AttemptID,
		VaultVersion: req.Reference.Version, Values: values})
	defer clear(raw)
	if err != nil || len(raw) > MaxResponseBytes {
		reject(http.StatusServiceUnavailable)
		return
	}
	encoded, err := jcs.Transform(raw)
	defer clear(encoded)
	if err != nil || len(encoded) > MaxResponseBytes || ctx.Err() != nil || !time.Now().Before(expires) || !validCaller(r.TLS, h.config.CallerURI) {
		reject(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	timing.Finish(guardtiming.OK)
	_, _ = w.Write(encoded)
}

func workloadGuardOutcome(status int, ctxErr error) guardtiming.Outcome {
	switch status {
	case http.StatusMethodNotAllowed, http.StatusBadRequest:
		return guardtiming.InvalidRequest
	case http.StatusUnauthorized:
		return guardtiming.Unauthenticated
	case http.StatusForbidden:
		return guardtiming.Denied
	case http.StatusConflict:
		return guardtiming.Replay
	}
	switch ctxErr {
	case context.DeadlineExceeded:
		return guardtiming.Deadline
	case context.Canceled:
		return guardtiming.Canceled
	default:
		return guardtiming.Unavailable
	}
}

func (h *WorkloadHandler) validRequest(r *http.Request) bool {
	u := r.URL
	validBody := r.ContentLength == 0 && len(r.TransferEncoding) == 0 &&
		(r.Body == nil || r.Body == http.NoBody) && len(r.Header.Values("Content-Type")) == 0
	if h.native != nil {
		validBody = r.ProtoMajor == 1 && r.ProtoMinor == 1 && r.ContentLength == -1 &&
			slices.Equal(r.TransferEncoding, []string{"chunked"}) && r.Body != nil && r.Body != http.NoBody &&
			slices.Equal(r.Header.Values("Content-Type"), []string{"application/jose"}) &&
			len(r.Header.Values("Expect")) == 0 && len(r.Header.Values(nativeWorkloadChallengeHeader)) == 0
	}
	return validBody && u != nil && u.Scheme == "" && u.Host == "" && u.User == nil && u.Opaque == "" &&
		u.RawPath == "" && !u.ForceQuery && u.Fragment == "" && u.RawFragment == "" &&
		len(u.Path) <= maxRouteBytes+len("/v1/") && len(u.RawQuery) <= len("version=")+19 && r.RequestURI == u.RequestURI() &&
		len(r.Trailer) == 0 && len(r.Header.Values("Content-Encoding")) == 0 &&
		matchesNamespace(r.Header.Values(NamespaceHeader), h.config.Endpoint.Namespace)
}

func (h *WorkloadHandler) matchRead(r *http.Request, endpoint vaultkv.Endpoint, ref workloaddelivery.Reference,
	attemptID string, deadline time.Time,
) (vaultkv.Route, bool) {
	route, ok := workloadRoute(h.config.Endpoint, ref)
	return route, ok && endpoint == h.config.Endpoint && route.Path == r.URL.Path && route.RawQuery == r.URL.RawQuery &&
		jwsv1.ValidJTI(attemptID) && time.Now().Before(deadline)
}

func workloadRoute(endpoint vaultkv.Endpoint, ref workloaddelivery.Reference) (vaultkv.Route, bool) {
	if !strings.HasPrefix(ref.Path, endpoint.KVMount+"/data/") || !ref.Valid() {
		return vaultkv.Route{}, false
	}
	return vaultkv.Route{Method: http.MethodGet, Path: "/v1/" + ref.Path, RawQuery: "version=" + ref.Version}, true
}

func (h *WorkloadHandler) read(ctx context.Context, request *http.Request, selected workloadAccess, req workloadgrant.Request,
	route vaultkv.Route, proof string, actor access.Actor, digest [sha256.Size]byte) ([]string, time.Time, error) {
	var values []string
	permit := DatabaseReadPermit{ValidUntil: req.Deadline}
	guardtiming.Enter(ctx, guardtiming.LiveCredential)
	err := selected.authority.WithOriginalCredential(ctx, actor, digest, func(ctx context.Context) error {
		guardtiming.Enter(ctx, guardtiming.Observation)
		allowed, err := selected.confirmRead(ctx, req, proof)
		if err != nil || ctx.Err() != nil || !validCaller(request.TLS, h.config.CallerURI) {
			return vaultkv.ErrUnavailable
		}
		if !allowed {
			return errIAMDenied
		}
		if h.database != nil {
			permit, err = h.databasePermit(ctx, req)
			if err != nil {
				return err
			}
		}
		consume, cancel := context.WithDeadline(ctx, permit.ValidUntil)
		defer cancel()
		guardtiming.Enter(consume, guardtiming.Consume)
		// Remember the attempt for the full signed window, including when
		// the shorter-lived provider observation expires before the proof.
		consumed, err := h.attempts.Consume(consume, req.AttemptID, req.Deadline)
		if err != nil {
			return vaultkv.ErrUnavailable
		}
		if !consumed {
			return errReplay
		}
		guardtiming.Enter(ctx, guardtiming.CredentialHandoff)
		return nil
	}, func(ctx context.Context, original []byte) error {
		if ctx.Err() != nil || !time.Now().Before(permit.ValidUntil) || !validCaller(request.TLS, h.config.CallerURI) {
			return vaultkv.ErrUnavailable
		}
		if sha256.Sum256(original) != digest {
			return access.ErrUnauthenticated
		}
		guardtiming.Enter(ctx, guardtiming.OpenBao)
		if h.database != nil {
			if permit.Read == nil {
				return vaultkv.ErrUnavailable
			}
			read, cancel := context.WithDeadline(ctx, permit.ValidUntil)
			defer cancel()
			selected, err := permit.Read(read)
			if err != nil || read.Err() != nil || len(selected) != len(req.Keys) || !time.Now().Before(permit.ValidUntil) {
				clear(selected)
				return vaultkv.ErrUnavailable
			}
			values = selected
			return nil
		}
		response, err := requestVault(ctx, h.upstream, h.origin, h.config, route, original, nil)
		if err != nil {
			return vaultkv.ErrUnavailable
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK || !vaultJSON(response) || response.ContentLength > maxVaultResponseBytes {
			return vaultkv.ErrUnavailable
		}
		raw, err := io.ReadAll(io.LimitReader(response.Body, maxVaultResponseBytes+1))
		defer clear(raw)
		if err != nil || len(raw) > maxVaultResponseBytes || ctx.Err() != nil {
			return vaultkv.ErrUnavailable
		}
		selected, err := vaultkv.DecodeWorkloadValues(raw, req.Reference.Version, req.Keys)
		if err != nil {
			return err
		}
		defer clear(selected)
		values = make([]string, len(req.Keys))
		for i, key := range req.Keys {
			values[i] = selected[key]
		}
		return nil
	})
	return values, permit.ValidUntil, err
}
