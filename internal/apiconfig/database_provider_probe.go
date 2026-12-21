// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	databaseProviderProbePath  = "/internal/iori/v1/database-provider-probe"
	databaseProviderProbeLimit = 4096
)

// NativeDatabaseProviderRuntime enrolls a separate listener for the metadata
// owner's identity. The API server keeps its separate admission listener. The
// CertificateFile and KeyFile can be reused for the write owner's other TLS
// roles when its certificate contains the needed extended key usages.
type NativeDatabaseProviderRuntime struct {
	// VaultAudience is the installation's federated workload audience.
	// The Environment-scoped writer requires it for profile reads.
	VaultAudience string
	Probe         dborderbridge.NativeDatabaseProviderProbeConfig
	Listen        ControllerListener
	PeerURI       string
	PeerSPKI      [sha256.Size]byte
}

type databaseProviderProbeRequest struct {
	Version   int                `json:"version"`
	RequestID string             `json:"requestId"`
	Scope     dborderowner.Scope `json:"scope"`
	Class     string             `json:"class"`
}

type databaseProviderProbeResponse struct {
	Request    databaseProviderProbeRequest `json:"request"`
	ValidUntil time.Time                    `json:"validUntil"`
}

// NewDatabaseProviderProbeClient returns the callback for Registered.Probe.
// The metadata owner needs only the mTLS route, without writer credentials.
func NewDatabaseProviderProbeClient(scope dborderowner.Scope, profile ownerhttp.Config) (dborderowner.DatabaseProviderProbe, error) {
	if profile.Path != "" && profile.Path != databaseProviderProbePath {
		return nil, dborderowner.ErrInvalid
	}
	profile.Path = databaseProviderProbePath
	profile.RequestLimit = databaseProviderProbeLimit
	profile.ResponseLimit = databaseProviderProbeLimit
	profile.MinTLSVersion = tls.VersionTLS13
	if profile.Timeout == 0 {
		profile.Timeout = dborderowner.DatabaseProviderProbeLifetime
	}
	client, err := ownerhttp.New(profile)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, asked dborderowner.Scope, class string) (time.Time, error) {
		if ctx == nil || ctx.Err() != nil || asked != scope || class == "" || len(class) > 64 {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		started := time.Now()
		ctx, cancel := context.WithDeadline(ctx, started.Add(dborderowner.DatabaseProviderProbeLifetime))
		defer cancel()
		id, err := uuid.NewRandom()
		if err != nil {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		request := databaseProviderProbeRequest{Version: 1, RequestID: id.String(), Scope: scope, Class: class}
		body, err := json.Marshal(request)
		if err != nil {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		raw, err := client.Post(ctx, body)
		var result databaseProviderProbeResponse
		if err != nil || ctx.Err() != nil || !decodeDatabaseOwnerPacket(raw, &result) || result.Request != request {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		until := result.ValidUntil
		if until.IsZero() {
			return time.Time{}, nil
		}
		now := time.Now()
		if !now.Before(until) || until.After(now.Add(dborderowner.DatabaseProviderProbeLifetime)) {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		if deadline, _ := ctx.Deadline(); deadline.Before(until) {
			until = deadline
		}
		if !time.Now().Before(until) || ctx.Err() != nil {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		return until.UTC(), nil
	}, nil
}

func databaseProviderProbeListener(config NativeDatabaseProviderRuntime) (*http.Server, error) {
	const name = "database provider probe"
	if !ownerhttp.ValidPeerURI(config.PeerURI) || config.PeerSPKI == ([sha256.Size]byte{}) {
		return nil, errors.New("database provider probe requires a metadata owner URI and SPKI")
	}
	server, err := ownerListener(config.Listen, name, dborderowner.DatabaseProviderProbeLifetime)
	if err != nil {
		return nil, err
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || !ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) ||
		leaf.URIs[0].String() == config.PeerURI || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == config.PeerSPKI {
		return nil, errors.New("database provider probe requires distinct enrolled writer and metadata owner identities")
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || !databaseOwnerPeerIdentity(config.PeerURI, config.PeerSPKI, &state) {
			return errors.New("database provider probe peer differs from the enrolled metadata owner")
		}
		return nil
	}
	server.ReadHeaderTimeout = dborderowner.DatabaseProviderProbeLifetime
	server.ReadTimeout = dborderowner.DatabaseProviderProbeLifetime
	return server, nil
}

func providerProbePeer(config NativeDatabaseProviderRuntime, state *tls.ConnectionState, now time.Time) bool {
	return databaseOwnerPeerIdentity(config.PeerURI, config.PeerSPKI, state) && ownerhttp.PeerValidAt(*state, now)
}

func databaseOwnerPeerIdentity(uri string, pin [sha256.Size]byte, state *tls.ConnectionState) bool {
	if state == nil || state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return false
	}
	leaf := state.PeerCertificates[0]
	return ownerhttp.MatchesPeerURI(leaf, uri) && sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == pin
}

func databaseProviderProbeHandler(config NativeDatabaseProviderRuntime, scope dborderowner.Scope, probe dborderowner.DatabaseProviderProbe) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.RequestURI() != databaseProviderProbePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !providerProbePeer(config, r.TLS, started) || len(r.Header.Values("Authorization")) != 0 ||
			len(r.Header.Values("X-Vault-Token")) != 0 || len(r.Header.Values("Cookie")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, databaseProviderProbeLimit))
		var request databaseProviderProbeRequest
		if err != nil || !decodeDatabaseOwnerPacket(raw, &request) || request.Version != 1 || request.Class == "" || len(request.Class) > 64 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		id, err := uuid.Parse(request.RequestID)
		if err != nil || id.Version() != 4 || id.String() != request.RequestID {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if request.Scope != scope {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		deadline := started.Add(dborderowner.DatabaseProviderProbeLifetime)
		if notAfter := r.TLS.PeerCertificates[0].NotAfter; notAfter.Before(deadline) {
			deadline = notAfter
		}
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		until, err := probe(ctx, request.Scope, request.Class)
		if err != nil || ctx.Err() != nil || !providerProbePeer(config, r.TLS, time.Now()) ||
			(!until.IsZero() && (!time.Now().Before(until) || until.After(deadline))) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, err := json.Marshal(databaseProviderProbeResponse{Request: request, ValidUntil: until.UTC()})
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}

// Both endpoints emit the same closed JSON shape. Its exact round trip also
// rejects added members, duplicate keys and alternate capitalization.
func decodeDatabaseOwnerPacket(raw []byte, into any) bool {
	if json.Unmarshal(raw, into) != nil {
		return false
	}
	wire, err := json.Marshal(into)
	defer clear(wire)
	return err == nil && bytes.Equal(raw, wire)
}
