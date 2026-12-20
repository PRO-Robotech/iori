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
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/httpbody"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	openBaoAuditProjectionName = "OpenBao native audit projection"
	openBaoAuditProjectionPath = "/internal/iori/v1/openbao-native-audit-projection"
	openBaoAuditCoveragePath   = "/internal/iori/v1/openbao-native-audit-coverage"
)

type openBaoAuditProjectionConfig struct {
	Version            int                `json:"version"`
	Timeout            Duration           `json:"timeout"`
	Listen             ControllerListener `json:"listen"`
	PeerURI            string             `json:"peerUri"`
	PeerSPKISHA256     string             `json:"peerSpkiSha256"`
	PeerSPKISHA256File string             `json:"peerSpkiSha256File,omitempty"`
	InstallationID     string             `json:"installationId"`
	VaultOrigin        string             `json:"vaultOrigin"`
	KVMount            string             `json:"kvMount"`
	VaultPathPrefix    string             `json:"vaultPathPrefix"`
	DeviceID           string             `json:"deviceId"`
	DeviceEpoch        string             `json:"deviceEpoch"`
	ClockUncertainty   string             `json:"clockUncertainty"`
	GrantPublicKeyFile string             `json:"grantPublicKeyFile,omitempty"`
}

// OpenNativeOpenBaoAuditProjection exposes only a typed projection from the
// installed read-only audit mount. This process has no OpenBao client.
func OpenNativeOpenBaoAuditProjection(ctx context.Context, path string) (*http.Server, func() error, error) {
	if ctx == nil || ctx.Err() != nil || !openBaoProjectionMaterialPath(path) {
		return nil, nil, dborderowner.ErrInvalid
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted OpenBao audit projection configuration")
	}
	defer clear(raw)
	var cfg openBaoAuditProjectionConfig
	if err := decodeStrictJSON(raw, &cfg, openBaoAuditProjectionName); err != nil {
		return nil, nil, err
	}
	if cfg.PeerSPKISHA256File != "" {
		if cfg.PeerSPKISHA256 != "" || !openBaoProjectionMaterialPath(cfg.PeerSPKISHA256File) {
			return nil, nil, dborderowner.ErrInvalid
		}
		pin, err := databaseProjectedPin(cfg.PeerSPKISHA256File)
		if err != nil {
			return nil, nil, err
		}
		cfg.PeerSPKISHA256 = fmt.Sprintf("%x", pin)
	}
	policy, err := cfg.policy()
	if err != nil {
		return nil, nil, err
	}
	server, err := cfg.listener()
	if err != nil {
		return nil, nil, err
	}
	if cfg.PeerSPKISHA256File != "" {
		leaf := server.TLSConfig.Certificates[0].Leaf
		serverKey := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		serverURI := leaf.URIs[0].String()
		server.TLSConfig.Certificates = nil
		server.TLSConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			pair, err := loadKeyPair(cfg.Listen.CertificateFile, cfg.Listen.KeyFile)
			if err != nil || pair.Leaf == nil || sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo) != serverKey ||
				!ownerhttp.MatchesPeerURI(pair.Leaf, serverURI) || !ownerhttp.CertificateChainValidAt([]*x509.Certificate{pair.Leaf}, time.Now()) ||
				!slices.Contains(pair.Leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
				return nil, dborderowner.ErrUnavailable
			}
			return &pair, nil
		}
	}
	journal, err := dbordereffect.NewOpenBaoNativeAuditProjection(policy)
	if err != nil {
		return nil, nil, errors.New("could not pin the dedicated read-only OpenBao audit journal")
	}
	server.BaseContext = func(net.Listener) context.Context { return ctx }
	var current openBaoCurrentAuditProjection
	if cfg.GrantPublicKeyFile != "" {
		public, err := loadD5LeasePublicKey(cfg.GrantPublicKeyFile)
		if err != nil || !openBaoProjectionMaterialPath(cfg.GrantPublicKeyFile) ||
			!distinctAssignmentDatabaseFiles(nil, cfg.GrantPublicKeyFile, cfg.Listen.CertificateFile, cfg.Listen.KeyFile, cfg.Listen.ClientCAFile) {
			_ = journal.Close()
			return nil, nil, dborderowner.ErrUnavailable
		}
		current = currentOpenBaoAuditProjector(cfg.InstallationID, cfg.DeviceID, public, journal.ProjectCurrent)
	}
	server.Handler = cfg.handler(journal.Project, journal.ConfirmCoverage, current)
	return server, journal.Close, nil
}

func (cfg openBaoAuditProjectionConfig) policy() (dbordereffect.OpenBaoAuditProjectionPolicy, error) {
	skew, err := time.ParseDuration(cfg.ClockUncertainty)
	policy := dbordereffect.OpenBaoAuditProjectionPolicy{InstallationID: cfg.InstallationID, VaultPathPrefix: cfg.VaultPathPrefix,
		Vault:    vaultkv.Endpoint{Origin: cfg.VaultOrigin, KVMount: cfg.KVMount, AuthMode: vaultkv.AuthProtectedOAuth},
		DeviceID: cfg.DeviceID, DeviceEpoch: cfg.DeviceEpoch, ClockUncertainty: skew}
	if err != nil || !policy.Valid() || cfg.Version != dbordereffect.OpenBaoAuditProjectionVersion {
		return dbordereffect.OpenBaoAuditProjectionPolicy{}, dborderowner.ErrInvalid
	}
	return policy, nil
}

func openBaoProjectionMaterialPath(path string) bool {
	return validMaterialPath(path) && path != "/bao" && !strings.HasPrefix(path, "/bao/")
}

func (cfg openBaoAuditProjectionConfig) listener() (*http.Server, error) {
	timeout := cfg.Timeout.Value()
	pin, err := ownerFingerprint(cfg.PeerSPKISHA256)
	if err != nil || pin == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(cfg.PeerURI) ||
		timeout <= 0 || timeout > dbordereffect.OpenBaoAuditProjectionTimeout || !openBaoProjectionMaterialPath(cfg.Listen.CertificateFile) ||
		!openBaoProjectionMaterialPath(cfg.Listen.KeyFile) || !openBaoProjectionMaterialPath(cfg.Listen.ClientCAFile) {
		return nil, dborderowner.ErrInvalid
	}
	server, err := ownerListener(cfg.Listen, openBaoAuditProjectionName, timeout)
	if err != nil {
		return nil, err
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || !ownerhttp.ValidPeerURI(leaf.URIs[0].String()) ||
		!ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) || leaf.URIs[0].String() == cfg.PeerURI ||
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == pin ||
		!ownerhttp.CertificateChainValidAt([]*x509.Certificate{leaf}, time.Now()) {
		return nil, dborderowner.ErrDenied
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.MaxVersion = tls.VersionTLS13
	server.TLSConfig.SessionTicketsDisabled = true
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || !databaseOwnerPeerIdentity(cfg.PeerURI, pin, &state) {
			return dborderowner.ErrDenied
		}
		return nil
	}
	server.Protocols = new(http.Protocols)
	server.Protocols.SetHTTP1(true)
	server.SetKeepAlivesEnabled(false)
	server.ReadHeaderTimeout, server.ReadTimeout, server.WriteTimeout = timeout, timeout, timeout
	return server, nil
}

func (cfg openBaoAuditProjectionConfig) handler(project func(context.Context, dbordereffect.OpenBaoAuditProjectionRequest) (dbordereffect.OpenBaoAuditProjectionResponse, error),
	coverage func(context.Context) (time.Time, time.Time, error), current openBaoCurrentAuditProjection,
) http.Handler {
	pin, _ := ownerFingerprint(cfg.PeerSPKISHA256)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		w.Header().Set("Cache-Control", "no-store")
		path := r.URL.RequestURI()
		if path != openBaoAuditProjectionPath && (path != openBaoAuditCoveragePath || coverage == nil) &&
			(path != openBaoCurrentAuditProjectionPath || current == nil) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !databaseOwnerPeerIdentity(cfg.PeerURI, pin, r.TLS) || !ownerhttp.PeerValidAt(*r.TLS, started) ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		if r.ContentLength <= 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		limit := int64(dbordereffect.OpenBaoAuditProjectionLimit)
		if path == openBaoCurrentAuditProjectionPath {
			limit = assignmentOpenBaoV2PortLimit
		}
		if httpbody.Cap(w, r, limit) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		deadline := started.Add(cfg.Timeout.Value())
		if notAfter := r.TLS.PeerCertificates[0].NotAfter; notAfter.Before(deadline) {
			deadline = notAfter
		}
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		raw, err := io.ReadAll(r.Body)
		defer clear(raw)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var projection any
		switch path {
		case openBaoCurrentAuditProjectionPath:
			var request assignmentOpenBaoV2ControlProof
			if !decodeDatabaseOwnerPacket(raw, &request) {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			projection, err = current(ctx, request)
		case openBaoAuditCoveragePath:
			request, ok := cfg.coverageRequest(raw)
			if !ok {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			coveredFrom, observed, readErr := coverage(ctx)
			projection, err = openBaoAuditCoverageResponse{Request: request, CoveredFrom: coveredFrom, ObservedAt: observed}, readErr
		default:
			var request dbordereffect.OpenBaoAuditProjectionRequest
			if !decodeDatabaseOwnerPacket(raw, &request) || request.Version != dbordereffect.OpenBaoAuditProjectionVersion {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			projection, err = project(ctx, request)
		}
		if errors.Is(err, dborderowner.ErrDenied) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err != nil || ctx.Err() != nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		body, err := json.Marshal(projection)
		if err != nil || int64(len(body)) > limit {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}
