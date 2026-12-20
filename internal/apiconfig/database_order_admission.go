// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	databaseOrderAdmissionPath    = "/internal/iori/v1/database-order-admission"
	databaseOrderAdmissionLimit   = 8 << 10
	databaseOrderAdmissionTimeout = 10 * time.Second
)

// NativeDatabaseOrderAdmissionRuntime is the separately installed signer for
// durable order admission. It holds neither registry nor provider write access.
type NativeDatabaseOrderAdmissionRuntime struct {
	Authority dborderbridge.NativeAdmissionConfig
	Listen    ControllerListener
	PeerURI   string
	PeerSPKI  [sha256.Size]byte
}

type databaseOrderAdmissionRequest struct {
	Version int                       `json:"version"`
	Source  dborderbridge.SourceOrder `json:"source"`
}

type databaseOrderAdmissionResponse struct {
	Version   int                    `json:"version"`
	Admission dborderowner.Admission `json:"admission"`
	Proof     string                 `json:"proof"`
}

type databaseOrderAdmissionClient struct {
	transport *ownerhttp.Client
	scope     dborderowner.Scope
	subject   string
}

func newDatabaseOrderAdmissionClient(scope dborderowner.Scope, controllerID string, profile ownerhttp.Config) (*databaseOrderAdmissionClient, error) {
	address := scope.Address
	if !jwsv1.ValidID(scope.InstallationID) || !jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		!jwsv1.ValidID(controllerID) || (profile.Path != "" && profile.Path != databaseOrderAdmissionPath) {
		return nil, dborderowner.ErrInvalid
	}
	profile.Path = databaseOrderAdmissionPath
	profile.RequestLimit = databaseOrderAdmissionLimit
	profile.ResponseLimit = databaseOrderAdmissionLimit
	profile.MinTLSVersion = tls.VersionTLS13
	if profile.Timeout == 0 {
		profile.Timeout = databaseOrderAdmissionTimeout
	}
	client, err := ownerhttp.New(profile)
	if err != nil {
		return nil, err
	}
	return &databaseOrderAdmissionClient{transport: client, scope: scope, subject: "service_account:" + controllerID}, nil
}

func (c *databaseOrderAdmissionClient) Admit(ctx context.Context, source dborderbridge.SourceOrder) (dborderowner.Admission, []byte, error) {
	var empty dborderowner.Admission
	if ctx == nil || ctx.Err() != nil {
		return empty, nil, dborderowner.ErrUnavailable
	}
	if source.Key.Scope != c.scope || source.ControllerSubjectID != c.subject {
		return empty, nil, dborderowner.ErrDenied
	}
	body, err := json.Marshal(databaseOrderAdmissionRequest{Version: 1, Source: source})
	if err != nil {
		return empty, nil, dborderowner.ErrInvalid
	}
	raw, status, err := c.transport.PostStatus(ctx, body)
	if err != nil || ctx.Err() != nil {
		return empty, nil, dborderowner.ErrUnavailable
	}
	if status == http.StatusForbidden {
		return empty, nil, dborderowner.ErrDenied
	}
	var result databaseOrderAdmissionResponse
	if status != http.StatusOK || !decodeDatabaseOwnerPacket(raw, &result) || result.Version != 1 ||
		!source.MatchesAdmission(result.Admission) || result.Proof == "" || len(result.Proof) > jwsv1.MaxProofBytes {
		return empty, nil, dborderowner.ErrUnavailable
	}
	return result.Admission, []byte(result.Proof), nil
}

// RunNativeDatabaseOrderAdmission serves decisions only to the enrolled writer.
func RunNativeDatabaseOrderAdmission(ctx context.Context, config NativeDatabaseOrderAdmissionRuntime) error {
	server, err := databaseOrderAdmissionSignerListener(config)
	if err != nil {
		return err
	}
	return apiserver.ServeOwner(ctx, server, "database order admission signer")
}

func databaseOrderAdmissionSignerListener(config NativeDatabaseOrderAdmissionRuntime) (*http.Server, error) {
	if !ownerhttp.ValidPeerURI(config.PeerURI) || config.PeerSPKI == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	authority, err := dborderbridge.NewNativeAdmissionAuthority(config.Authority)
	if err != nil {
		return nil, err
	}
	server, err := ownerListener(config.Listen, "database order admission signer", databaseOrderAdmissionTimeout)
	if err != nil {
		return nil, err
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	proofKey, err := x509.MarshalPKIXPublicKey(config.Authority.Key.PrivateKey.Public())
	if err != nil || leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || !ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) {
		return nil, dborderowner.ErrInvalid
	}
	ownSPKI := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	proofSPKI := sha256.Sum256(proofKey)
	if leaf.URIs[0].String() == config.PeerURI || ownSPKI == config.PeerSPKI || proofSPKI == config.PeerSPKI || proofSPKI == ownSPKI {
		return nil, dborderowner.ErrDenied
	}
	peerURI, peerSPKI := config.PeerURI, config.PeerSPKI
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || !databaseOwnerPeerIdentity(peerURI, peerSPKI, &state) {
			return dborderowner.ErrDenied
		}
		return nil
	}
	server.Handler = databaseOrderAdmissionHandler(config.Authority.Settings.Scope, authority)
	return server, nil
}

func databaseOrderAdmissionHandler(scope dborderowner.Scope, authority dborderbridge.AdmissionAuthority) http.Handler {
	return scopedDatabaseOrderAdmissionHandler(func(asked dborderowner.Scope) bool { return asked == scope }, authority)
}

func scopedDatabaseOrderAdmissionHandler(allowed func(dborderowner.Scope) bool, authority dborderbridge.AdmissionAuthority) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.RequestURI() != databaseOrderAdmissionPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 {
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
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, databaseOrderAdmissionLimit))
		var request databaseOrderAdmissionRequest
		if err != nil || !decodeDatabaseOwnerPacket(raw, &request) || request.Version != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if allowed == nil || !allowed(request.Source.Key.Scope) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), databaseOrderAdmissionTimeout)
		defer cancel()
		fact, proof, err := authority.Admit(ctx, request.Source)
		if ctx.Err() == nil && errors.Is(err, dborderowner.ErrDenied) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err != nil || ctx.Err() != nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
			!request.Source.MatchesAdmission(fact) || len(proof) == 0 || len(proof) > jwsv1.MaxProofBytes {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, err := json.Marshal(databaseOrderAdmissionResponse{Version: 1, Admission: fact, Proof: string(proof)})
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}
