// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobeffectapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

const (
	JobPodRegistrationPath = "/v1/register-job-pod"
	maxJobPodRegistration  = 4 << 10
)

type jobPodRegistrationWire struct {
	Version   int                                `json:"version"`
	Candidate launchadmission.JobPodRegistration `json:"candidate"`
}

// JobPodRegistrationClient forwards a validating CREATE to one pinned owner.
type JobPodRegistrationClient struct {
	owner *ownerhttp.Client
}

var _ launchadmission.JobPodRegistrar = (*JobPodRegistrationClient)(nil)

func NewJobPodRegistrationClient(config ownerhttp.Config) (*JobPodRegistrationClient, error) {
	if (config.Path != "" && config.Path != JobPodRegistrationPath) || config.Timeout <= 0 || config.Timeout > 3*time.Second {
		return nil, jobledger.ErrInvalid
	}
	config.Path = JobPodRegistrationPath
	config.RequestLimit, config.ResponseLimit = maxJobPodRegistration, 1
	config.MinTLSVersion = tls.VersionTLS13
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	return &JobPodRegistrationClient{owner: owner}, nil
}

func (c *JobPodRegistrationClient) RegisterJobPod(ctx context.Context, candidate launchadmission.JobPodRegistration) error {
	if !candidate.Valid() {
		return jobledger.ErrInvalid
	}
	raw, err := json.Marshal(jobPodRegistrationWire{Version: version, Candidate: candidate})
	if err != nil {
		return jobledger.ErrInvalid
	}
	payload, err := jcs.Transform(raw)
	if err != nil {
		return jobledger.ErrInvalid
	}
	return c.owner.PostNoContent(ctx, payload)
}

// NewJobPodRegistrationHandler serves only the exact launcher peer. The
// server must verify client certificates and limit the request read time.
func NewJobPodRegistrationHandler(peer string, timeout time.Duration, registrar launchadmission.JobPodRegistrar) (http.Handler, error) {
	if !ownerhttp.ValidPeerURI(peer) || timeout <= 0 || timeout > 3*time.Second || registrar == nil {
		return nil, jobledger.ErrInvalid
	}
	return &jobPodRegistrationHandler{peer: peer, timeout: timeout, registrar: registrar}, nil
}

type jobPodRegistrationHandler struct {
	peer      string
	timeout   time.Duration
	registrar launchadmission.JobPodRegistrar
}

func (h *jobPodRegistrationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != JobPodRegistrationPath || r.URL.Opaque != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authenticated(r) {
		fail(w, jobledger.ErrDenied)
		return
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.Fragment != "" ||
		r.URL.User != nil || len(r.Trailer) != 0 || len(r.Header.Values("Authorization")) != 0 ||
		len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.Header.Values(wirejson.VaultAuthorizationHeader)) != 0 ||
		len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
		fail(w, jobledger.ErrInvalid)
		return
	}
	if !jsonRequest(r.Header.Values("Content-Type")) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	if r.ContentLength > maxJobPodRegistration {
		fail(w, &http.MaxBytesError{Limit: maxJobPodRegistration})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.timeout)
	defer cancel()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJobPodRegistration))
	if err != nil {
		fail(w, err)
		return
	}
	var packet jobPodRegistrationWire
	if len(r.Trailer) != 0 || !jwsv1.DecodeCanonical(raw, &packet) || packet.Version != version || !packet.Candidate.Valid() {
		fail(w, jobledger.ErrInvalid)
		return
	}
	if !h.authenticated(r) {
		fail(w, jobledger.ErrDenied)
		return
	}
	if ctx.Err() == nil {
		err = h.registrar.RegisterJobPod(ctx, packet.Candidate)
	}
	if ctx.Err() != nil {
		fail(w, ctx.Err())
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *jobPodRegistrationHandler) authenticated(r *http.Request) bool {
	return r.TLS != nil && r.TLS.Version == tls.VersionTLS13 && ownerhttp.PeerValidAt(*r.TLS, time.Now()) &&
		ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], h.peer)
}
