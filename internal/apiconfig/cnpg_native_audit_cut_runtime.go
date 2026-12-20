// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const cnpgAuditAuthorityName = "CNPG native audit authority"

type cnpgAuditAuthorityConfig struct {
	Version             int                    `json:"version"`
	Timeout             Duration               `json:"timeout"`
	AuditFile           string                 `json:"auditFile"`
	CutKeyFile          string                 `json:"cutKeyFile"`
	CreateWebhookName   string                 `json:"createWebhookName"`
	ConfigurationSHA256 string                 `json:"configurationSha256"`
	APIServer           cnpgAuditAPIServerFile `json:"apiServer"`
	Namespace           cnpgAuditNamespaceFile `json:"namespace"`
	Reader              cnpgAuditPortFile      `json:"reader"`
	Lifecycle           cnpgAuditPortFile      `json:"lifecycle"`
	Events              cnpgAuditPortFile      `json:"events"`
	Ops                 *OpsListener           `json:"ops,omitempty"`

	QualificationCapture *databaseQualificationCaptureEnrollment `json:"qualificationCapture,omitempty"`
}

// NewCNPGNativeAuditArmProbe gives an enrolled reader an exact-epoch gate for
// accepting new orders. The operator supplies the independently pinned epoch.
func NewCNPGNativeAuditArmProbe(endpoint AssignmentDatabaseQualificationEndpoint, epoch dbordereffect.CNPGNativeAuditCoverageEpoch,
	timeout time.Duration,
) (func(context.Context) error, error) {
	transport, err := endpoint.load(timeout)
	if err != nil {
		return nil, err
	}
	transport.Path = cnpgAuditArmedPath
	transport.RequestLimit = assignmentDatabaseAuditLimit
	transport.ResponseLimit = 1
	transport.MinTLSVersion = tls.VersionTLS13
	transport.CancelDialWithRequest = true
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	request, err := json.Marshal(cnpgAuditArmedRequest{Version: 1, Epoch: epoch})
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	return func(ctx context.Context) error {
		if err := client.PostNoContent(ctx, request); err != nil {
			return dborderowner.ErrUnavailable
		}
		return nil
	}, nil
}

type cnpgAuditAPIServerFile struct {
	Origin     string `json:"origin"`
	UID        string `json:"uid"`
	SPKISHA256 string `json:"spkiSha256"`
}

type cnpgAuditNamespaceFile struct {
	InstallationID string `json:"installationId"`
	ClusterID      string `json:"clusterId"`
	Name           string `json:"name"`
	UID            string `json:"uid"`
	AccountID      string `json:"accountId,omitempty"`
	ProjectID      string `json:"projectId,omitempty"`
	ApplicationID  string `json:"applicationId,omitempty"`
	EnvironmentID  string `json:"environmentId,omitempty"`
}

type cnpgAuditPortFile struct {
	Listen   ControllerListener `json:"listen"`
	PeerURI  string             `json:"peerUri"`
	PeerSPKI string             `json:"peerSpkiSha256"`
}

// RunNativeCNPGCutAuthority serves one audit epoch on dedicated TLS listeners
// for reads, lifecycle confirmation and webhook event receipt.
func RunNativeCNPGCutAuthority(ctx context.Context, path string) error {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return errors.New("could not read trusted CNPG native audit authority configuration")
	}
	defer clear(raw)
	var format struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &format) != nil {
		return dborderowner.ErrInvalid
	}
	var servers []*http.Server
	var authority *cnpgAuditCutAuthority
	if format.Version != 2 {
		var cfg cnpgAuditAuthorityConfig
		if err := decodeStrictJSON(raw, &cfg, cnpgAuditAuthorityName); err != nil {
			return err
		}
		servers, authority, err = cfg.open()
	} else {
		var cfg cnpgKindAuditBootstrap
		if err := decodeStrictJSON(raw, &cfg, cnpgAuditAuthorityName); err != nil {
			return err
		}
		startup, cancel := context.WithTimeout(ctx, 30*time.Second)
		servers, authority, err = cfg.open(startup)
		cancel()
	}
	if err != nil {
		return err
	}
	if authority.kind != nil {
		defer authority.kind.Close()
	} else {
		defer authority.coverage.Close()
	}

	// Acquire all sockets before admitting traffic on any of them.
	listeners := make([]net.Listener, 0, len(servers))
	var bind net.ListenConfig
	for _, server := range servers {
		listener, err := bind.Listen(ctx, "tcp", server.Addr)
		if err != nil {
			return errors.New("could not bind all CNPG native audit authority listeners")
		}
		defer listener.Close()
		listeners = append(listeners, listener)
	}
	group, lifetime := errgroup.WithContext(ctx)
	if authority.publication != nil {
		group.Go(func() error { return authority.publication.run(lifetime) })
	}
	if authority.guard != nil {
		group.Go(func() error { return authority.guard.run(lifetime) })
	}
	if authority.createAudit != nil {
		group.Go(func() error { return authority.createAudit.run(lifetime) })
	}
	if authority.qualification != nil {
		group.Go(func() error { return authority.qualification.run(lifetime) })
	}
	if authority.kindGrants != nil {
		group.Go(func() error { return authority.kindGrants.run(lifetime) })
	}
	if authority.migrationBroker != nil {
		group.Go(func() error { return authority.migrationBroker.run(lifetime) })
	}
	for i, server := range servers {
		server.BaseContext = func(net.Listener) context.Context { return lifetime }
		group.Go(func() error {
			if server.TLSConfig == nil {
				return serveCNPGNativeAuditOps(lifetime, listeners[i], server)
			}
			return apiserver.ServeBoundOwner(lifetime, listeners[i], server, cnpgAuditAuthorityName)
		})
	}
	return group.Wait()
}

func (cfg cnpgAuditAuthorityConfig) open() ([]*http.Server, *cnpgAuditCutAuthority, error) {
	timeout := cfg.Timeout.Value()
	if cfg.Version != 1 || timeout <= 0 || timeout > 30*time.Second || !validMaterialPath(cfg.AuditFile) ||
		!validMaterialPath(cfg.CutKeyFile) || cfg.AuditFile == cfg.CutKeyFile || !strings.Contains(cfg.CreateWebhookName, ".") {
		return nil, nil, dborderowner.ErrInvalid
	}
	private, err := loadEd25519SigningKey(cfg.CutKeyFile, true)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		return nil, nil, dborderowner.ErrInvalid
	}
	epoch := cfg.epoch()
	seenPins := map[[sha256.Size]byte]bool{epoch.APIServer.SPKISHA256: true}
	proofPin := sha256.Sum256(keyDER)
	if seenPins[proofPin] {
		return nil, nil, dborderowner.ErrDenied
	}
	seenPins[proofPin] = true
	seenURIs, seenAddresses := make(map[string]bool), make(map[string]bool)
	ports := []cnpgAuditPortFile{cfg.Reader, cfg.Lifecycle, cfg.Events}
	servers := make([]*http.Server, 0, len(ports))
	for _, port := range ports {
		server, err := port.listener(timeout)
		if err != nil {
			return nil, nil, err
		}
		peer := port.peer()
		leaf := server.TLSConfig.Certificates[0].Leaf
		servingURI, servingPin := leaf.URIs[0].String(), sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if servingURI == peer.URI || servingPin == peer.SPKISHA256 || seenPins[servingPin] || seenPins[peer.SPKISHA256] ||
			seenURIs[servingURI] || seenURIs[peer.URI] || seenAddresses[server.Addr] {
			return nil, nil, dborderowner.ErrDenied
		}
		seenPins[servingPin], seenPins[peer.SPKISHA256] = true, true
		seenURIs[servingURI], seenURIs[peer.URI], seenAddresses[server.Addr] = true, true, true
		servers = append(servers, server)
	}
	coverage, err := dbordereffect.NewCNPGNativeAuditCoverage(dbordereffect.CNPGNativeAuditCoverageConfig{
		Epoch: epoch, Path: cfg.AuditFile, Webhook: cfg.Events.peer(), Boundary: cfg.Lifecycle.peer(),
	})
	if err != nil {
		return nil, nil, err
	}
	authority := &cnpgAuditCutAuthority{coverage: coverage, epoch: epoch, webhookName: cfg.CreateWebhookName, signingKey: private}
	servers[0].Handler = cfg.Reader.protect(timeout, http.HandlerFunc(authority.serveReader))
	servers[1].Handler = cfg.Lifecycle.protect(timeout, http.HandlerFunc(authority.serveLifecycle))
	servers[2].Handler = cfg.Events.protect(timeout, coverage)
	if capture := cfg.QualificationCapture; capture != nil {
		caller, err := capture.Caller.peer()
		if err != nil || seenPins[caller.SPKISHA256] || seenURIs[caller.URI] {
			coverage.Close()
			return nil, nil, dborderowner.ErrDenied
		}
		if err := capture.mount(servers[0], authority, cfg.AuditFile, caller); err != nil {
			coverage.Close()
			return nil, nil, err
		}
	}
	if cfg.Ops != nil {
		if !validListenerAddress(cfg.Ops.Address) || seenAddresses[cfg.Ops.Address] {
			coverage.Close()
			return nil, nil, dborderowner.ErrInvalid
		}
		ops := ownerHTTPServer(cfg.Ops.Address, nil, timeout)
		ops.Handler = http.HandlerFunc(authority.serveOps)
		servers = append(servers, ops)
	}
	return servers, authority, nil
}

func serveCNPGNativeAuditOps(ctx context.Context, listener net.Listener, server *http.Server) error {
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return errors.New("could not serve the CNPG native audit readiness listener")
	}
	return nil
}

func (cfg cnpgAuditAuthorityConfig) epoch() dbordereffect.CNPGNativeAuditCoverageEpoch {
	namespace := cfg.Namespace
	return dbordereffect.CNPGNativeAuditCoverageEpoch{
		APIServer: dbordereffect.CNPGWriterGuardAPIServer{Origin: cfg.APIServer.Origin, UID: cfg.APIServer.UID, SPKISHA256: cnpgAuditSHA256(cfg.APIServer.SPKISHA256)},
		Namespace: dbordereffect.NamespaceTarget{
			Scope: dborderowner.Scope{InstallationID: namespace.InstallationID, Address: store.Address{
				AccountID: namespace.AccountID, ProjectID: namespace.ProjectID, ApplicationID: namespace.ApplicationID, EnvironmentID: namespace.EnvironmentID,
			}},
			ClusterID: namespace.ClusterID, Namespace: namespace.Name, NamespaceUID: namespace.UID,
		},
		ConfigurationSHA256: cnpgAuditSHA256(cfg.ConfigurationSHA256),
	}
}

func cnpgAuditSHA256(value string) [sha256.Size]byte {
	var digest [sha256.Size]byte
	if len(value) != hex.EncodedLen(len(digest)) {
		return digest
	}
	if n, err := hex.Decode(digest[:], []byte(value)); err != nil || n != len(digest) || hex.EncodeToString(digest[:]) != value {
		return [sha256.Size]byte{}
	}
	return digest
}

func (port cnpgAuditPortFile) peer() dbordereffect.CNPGNativeAuditCoveragePeer {
	return dbordereffect.CNPGNativeAuditCoveragePeer{URI: port.PeerURI, SPKISHA256: cnpgAuditSHA256(port.PeerSPKI)}
}

func (port cnpgAuditPortFile) listener(timeout time.Duration) (*http.Server, error) {
	peer := port.peer()
	if !ownerhttp.ValidPeerURI(peer.URI) || peer.SPKISHA256 == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	server, err := ownerListener(port.Listen, cnpgAuditAuthorityName, timeout)
	if err != nil {
		return nil, err
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || !ownerhttp.ValidPeerURI(leaf.URIs[0].String()) ||
		!ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) || !ownerhttp.CertificateChainValidAt([]*x509.Certificate{leaf}, time.Now()) {
		return nil, dborderowner.ErrInvalid
	}
	tlsConfig := server.TLSConfig
	tlsConfig.MinVersion, tlsConfig.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	tlsConfig.SessionTicketsDisabled = true
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || !databaseOwnerPeerIdentity(peer.URI, peer.SPKISHA256, &state) {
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

func (port cnpgAuditPortFile) protect(timeout time.Duration, next http.Handler) http.Handler {
	peer := port.peer()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		now := time.Now()
		if !databaseOwnerPeerIdentity(peer.URI, peer.SPKISHA256, r.TLS) || !ownerhttp.PeerValidAt(*r.TLS, now) ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		deadline := now.Add(timeout)
		if notAfter := r.TLS.PeerCertificates[0].NotAfter; notAfter.Before(deadline) {
			deadline = notAfter
		}
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
