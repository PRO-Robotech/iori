// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	cnpgKindWriterFenceName    = "CNPG Kind writer fence"
	cnpgKindWriterFencePort    = ":20447"
	cnpgKindWriterFencePath    = "/internal/cnpg/writer-fence/v1"
	cnpgKindWriterFenceHost    = "openbao-platform-controller.prt-openbao.svc.cluster.local"
	cnpgKindWriterFenceServer  = "spiffe://iori-kind.local/owners/openbao-platform-database"
	cnpgKindWriterFenceCaller  = "spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-wal"
	cnpgKindWriterFenceLimit   = 16 << 10
	cnpgKindWriterFenceTimeout = 5 * time.Second
)

type cnpgKindWriterFenceQuery struct {
	Version int                                     `json:"version"`
	Query   dbordereffect.CNPGWriterGuardFenceQuery `json:"query"`
}

type cnpgKindWriterFenceResponse struct {
	Version     int                                           `json:"version"`
	Observation dbordereffect.CNPGWriterGuardFenceObservation `json:"observation"`
	Signature   []byte                                        `json:"signature"`
}

// NewCNPGKindWriterFenceReader connects the existing collector to the
// separate operator proof service, using the dedicated WAL client leaf.
func NewCNPGKindWriterFenceReader(endpoint AssignmentDatabaseQualificationEndpoint, timeout time.Duration) (
	dbordereffect.ReadCNPGWriterGuardFence, error,
) {
	if endpoint.Owner.Origin != "https://"+cnpgKindWriterFenceHost+cnpgKindWriterFencePort || endpoint.Owner.PeerURI != cnpgKindWriterFenceServer ||
		timeout <= 0 || timeout > cnpgKindWriterFenceTimeout {
		return nil, dborderowner.ErrInvalid
	}
	transport, err := endpoint.load(timeout)
	if err != nil {
		return nil, err
	}
	if !ownerhttp.MatchesPeerURI(transport.ClientCertificate.Leaf, cnpgKindWriterFenceCaller) {
		return nil, dborderowner.ErrDenied
	}
	transport.Path = cnpgKindWriterFencePath
	transport.RequestLimit, transport.ResponseLimit = cnpgKindWriterFenceLimit, cnpgKindWriterFenceLimit
	transport.MinTLSVersion = tls.VersionTLS13
	transport.CancelDialWithRequest = true
	client, err := ownerhttp.New(transport)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, query dbordereffect.CNPGWriterGuardFenceQuery) (dbordereffect.CNPGWriterGuardFenceObservation, []byte, error) {
		var empty dbordereffect.CNPGWriterGuardFenceObservation
		packet, err := json.Marshal(cnpgKindWriterFenceQuery{Version: 1, Query: query})
		if err != nil {
			return empty, nil, dborderowner.ErrInvalid
		}
		raw, err := client.Post(ctx, packet)
		if err != nil {
			return empty, nil, dborderowner.ErrUnavailable
		}
		var reply cnpgKindWriterFenceResponse
		if !decodeDatabaseOwnerPacket(raw, &reply) || reply.Version != 1 || reply.Observation.Query != query ||
			len(reply.Signature) != ed25519.SignatureSize {
			return empty, nil, dborderowner.ErrDenied
		}
		return reply.Observation, reply.Signature, nil
	}, nil
}

// RunCNPGKindWriterFenceAuthority starts the optional TLS listener in the
// existing OpenBao platform controller. Certificate projections may arrive
// after that controller has started. The live attestations are checked on
// each request, independently of the early OpenBao readiness listener.
func RunCNPGKindWriterFenceAuthority(ctx context.Context, profile, origin string, listen ControllerListener,
	tokenFile, kubeCAFile, webhookCAFile, signingKeyFile string,
) error {
	if ctx == nil {
		return dborderowner.ErrInvalid
	}
	cfg, err := loadCNPGKindWriterFenceProfile(profile, origin, listen, tokenFile, kubeCAFile, webhookCAFile, signingKeyFile)
	if err != nil {
		return err
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		server, authority, err := cfg.open()
		if errors.Is(err, dborderowner.ErrUnavailable) {
			timer.Reset(5 * time.Second)
			continue
		}
		if err != nil {
			return err
		}
		defer authority.stop()
		var bind net.ListenConfig
		listener, err := bind.Listen(ctx, "tcp", server.Addr)
		if err != nil {
			return errors.New("could not bind the CNPG writer fence listener")
		}
		server.BaseContext = func(net.Listener) context.Context { return ctx }
		// Freeze issuance as soon as shutdown starts, ahead of the HTTP drain.
		stop := context.AfterFunc(ctx, authority.stop)
		defer stop()
		return apiserver.ServeBoundOwner(ctx, listener, server, cnpgKindWriterFenceName)
	}
}

type cnpgKindWriterFenceProfile struct {
	Version          int    `json:"version"`
	InstallationID   string `json:"installationId"`
	ControlPlaneNode string `json:"controlPlaneNode"`
}

type cnpgKindWriterFenceAuthorityConfig struct {
	cnpgKindWriterFenceProfile
	origin                                               string
	listen                                               ControllerListener
	tokenFile, kubeCAFile, webhookCAFile, signingKeyFile string
}

func loadCNPGKindWriterFenceProfile(profile, origin string, listen ControllerListener,
	tokenFile, kubeCAFile, webhookCAFile, signingKeyFile string,
) (cnpgKindWriterFenceAuthorityConfig, error) {
	var result cnpgKindWriterFenceAuthorityConfig
	normalized, err := ioriclient.NormalizeOrigin(origin)
	if err != nil || normalized != origin || listen.Address != cnpgKindWriterFencePort ||
		!distinctAssignmentDatabaseFiles(nil, profile, listen.CertificateFile, listen.KeyFile, listen.ClientCAFile,
			tokenFile, kubeCAFile, webhookCAFile, signingKeyFile) {
		return result, dborderowner.ErrInvalid
	}
	raw, err := readMaterial(profile, maxConfigSize, false)
	if err != nil {
		return result, dborderowner.ErrUnavailable
	}
	if err := decodeStrictJSON(raw, &result.cnpgKindWriterFenceProfile, cnpgKindWriterFenceName); err != nil {
		return result, err
	}
	if result.Version != 1 || !jwsv1.ValidID(result.InstallationID) || !cnpgKindWriterFenceNode.MatchString(result.ControlPlaneNode) {
		return result, dborderowner.ErrInvalid
	}
	result.origin, result.listen = origin, listen
	result.tokenFile, result.kubeCAFile, result.webhookCAFile, result.signingKeyFile = tokenFile, kubeCAFile, webhookCAFile, signingKeyFile
	return result, nil
}

func (cfg cnpgKindWriterFenceAuthorityConfig) open() (*http.Server, *cnpgKindWriterFenceAuthority, error) {
	server, err := ownerListener(cfg.listen, cnpgKindWriterFenceName, cnpgKindWriterFenceTimeout)
	if err != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	roots, err := LoadRoots(cfg.kubeCAFile)
	if err != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	webhookCA, err := readMaterial(cfg.webhookCAFile, maxCertificateSize, false)
	if err != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	private, err := loadEd25519SigningKey(cfg.signingKeyFile, true)
	if err != nil {
		return nil, nil, dborderowner.ErrUnavailable
	}
	signerDER, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		clear(private)
		return nil, nil, dborderowner.ErrInvalid
	}
	serving := server.TLSConfig.Certificates[0].Leaf
	if serving == nil || serving.VerifyHostname(cnpgKindWriterFenceHost) != nil ||
		!ownerhttp.MatchesPeerURI(serving, cnpgKindWriterFenceServer) ||
		sha256.Sum256(signerDER) == sha256.Sum256(serving.RawSubjectPublicKeyInfo) ||
		!x509.NewCertPool().AppendCertsFromPEM(webhookCA) {
		clear(private)
		return nil, nil, dborderowner.ErrDenied
	}
	bootstrap, err := ioriclient.NewSingleExchangeTransport("")
	if err != nil {
		clear(private)
		return nil, nil, err
	}
	bootstrap.TLSClientConfig.RootCAs = roots.Clone()
	authority := &cnpgKindWriterFenceAuthority{cfg: cfg, roots: roots, webhookCA: webhookCA, signingKey: private,
		signingPin: sha256.Sum256(signerDER), servingPin: sha256.Sum256(serving.RawSubjectPublicKeyInfo),
		bootstrap: cnpgKindWriterFenceHTTPClient(bootstrap)}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.SessionTicketsDisabled = true
	server.TLSConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		current, err := loadKeyPair(cfg.listen.CertificateFile, cfg.listen.KeyFile)
		if err != nil || current.Leaf == nil || !ownerhttp.MatchesPeerURI(current.Leaf, cnpgKindWriterFenceServer) ||
			current.Leaf.VerifyHostname(cnpgKindWriterFenceHost) != nil || sha256.Sum256(current.Leaf.RawSubjectPublicKeyInfo) != authority.servingPin {
			return nil, dborderowner.ErrUnavailable
		}
		return &current, nil
	}
	server.TLSConfig.Certificates = nil
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 ||
			!ownerhttp.MatchesPeerURI(state.PeerCertificates[0], cnpgKindWriterFenceCaller) {
			return dborderowner.ErrDenied
		}
		return nil
	}
	server.Handler = authority
	server.SetKeepAlivesEnabled(false)
	return server, authority, nil
}
