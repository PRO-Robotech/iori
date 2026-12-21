// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type walOwnerConfiguration struct {
	Version                int                       `json:"version"`
	InstallationID         string                    `json:"installationId"`
	Profile                walauthority.Profile      `json:"profile,omitempty"`
	CallerURI              string                    `json:"callerUri"`
	AllowedCallers         map[string]walOwnerCaller `json:"allowedCallers,omitempty"`
	Timeout                Duration                  `json:"timeout"`
	Listen                 ControllerListener        `json:"listen"`
	Quorum                 *walOwnerQuorum           `json:"quorum,omitempty"`
	Kubernetes             *walOwnerKubernetes       `json:"kubernetes,omitempty"`
	KindInstallation       *walOwnerKindInstallation `json:"kindInstallation,omitempty"`
	ControllerObservations bool                      `json:"controllerObservations,omitempty"`
	LocalController        bool                      `json:"localController,omitempty"`
	Postgres               *walOwnerPostgres         `json:"postgres,omitempty"`
	expectedIntake         *genesisIntake
	assignmentController   bool
}

type walOwnerCaller struct {
	URI            string `json:"uri"`
	SPKISHA256     string `json:"spkiSha256,omitempty"`
	SPKISHA256File string `json:"spkiSha256File,omitempty"`
}

type walOwnerKubernetes struct {
	Origin    string `json:"origin"`
	CAFile    string `json:"caFile"`
	TokenFile string `json:"tokenFile"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

type walOwnerQuorum struct {
	Key       string              `json:"key"`
	ClusterID string              `json:"clusterId"`
	Timeout   Duration            `json:"timeout"`
	Endpoints []walQuorumEndpoint `json:"endpoints"`
	TLS       MTLS                `json:"tls"`
}

type walQuorumEndpoint struct {
	Address           string `json:"address"`
	MemberID          string `json:"memberId"`
	CertificateSHA256 string `json:"certificateSha256"`
}

type walOwnerPostgres struct {
	MaxReplyAge                    Duration                        `json:"maxReplyAge"`
	Peers                          map[string]walPeer              `json:"peers"`
	CNPG                           *walauthority.CNPGTopology      `json:"cnpg,omitempty"`
	KindPlacement                  *walauthority.KindCNPGPlacement `json:"kindPlacement,omitempty"`
	CNPGServerCertificateFile      string                          `json:"cnpgServerCertificateFile,omitempty"`
	CNPGReplicationCertificateFile string                          `json:"cnpgReplicationCertificateFile,omitempty"`
}

type walPeer struct {
	DSNFile           string                `json:"dsnFile"`
	CAFile            string                `json:"caFile"`
	CertificateSHA256 string                `json:"certificateSha256"`
	ReplicationClient *walReplicationClient `json:"replicationClient"`
}

type walReplicationClient struct {
	Role      string `json:"role"`
	SubjectDN string `json:"subjectDn"`
	IssuerDN  string `json:"issuerDn"`
	Serial    string `json:"serial"`
}

// OpenWALOwner serves standalone Kind installations and external production owners.
func OpenWALOwner(ctx context.Context, path string) (*http.Server, func() error, error) {
	return openWALListener(ctx, path, false, localKindWALSocket)
}

// OpenWALPublication serves the installed proxy API. A misplaced or stale
// configuration must never turn a serving process into a Kubernetes reader.
func OpenWALPublication(ctx context.Context, path string) (*http.Server, func() error, error) {
	return openWALListener(ctx, path, true, localKindWALSocket)
}

func openWALListener(ctx context.Context, path string, publication bool, localSocket string) (*http.Server, func() error, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted WAL owner configuration")
	}
	defer clear(raw)
	var cfg walOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "WAL owner configuration"); err != nil {
		return nil, nil, err
	}
	if cfg.LocalController {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil || fields["controllerObservations"] != nil {
			return nil, nil, errors.New("local Kind WAL API cannot configure an assignment observation source")
		}
	}
	proxyListener := cfg.ControllerObservations || cfg.LocalController && cfg.Listen.Address == ":10443"
	if proxyListener != publication || cfg.LocalController && !publication && cfg.Listen.Address != ":8443" {
		return nil, nil, errors.New("WAL source does not match the configured controller role")
	}
	timeout := cfg.Timeout.Value()
	if cfg.Version != 1 || timeout <= 0 || timeout > 3*time.Second {
		return nil, nil, errors.New("WAL owner configuration requires version 1 and a timeout up to 3s")
	}
	if !cfg.Profile.Valid() {
		return nil, nil, errors.New("invalid WAL owner profile")
	}
	if err := cfg.validateObservationSource(); err != nil {
		return nil, nil, err
	}
	if err := cfg.installedPublicReferences().resolve(raw); err != nil {
		return nil, nil, err
	}
	callers, err := cfg.pinnedCallers()
	if err != nil {
		return nil, nil, err
	}
	server, err := ownerListener(cfg.Listen, "WAL owner", timeout)
	if err != nil {
		return nil, nil, err
	}
	var activity *walauthority.OwnerActivity
	if cfg.Profile == walauthority.ProfileKindSingleNode {
		activity = new(walauthority.OwnerActivity)
	}
	ownerConfig := walauthority.OwnerConfig{
		InstallationID: cfg.InstallationID, Profile: cfg.Profile, CallerURI: cfg.CallerURI, AllowedCallers: callers, Timeout: timeout,
		Activity: activity,
	}
	var release func() error
	switch {
	case cfg.ControllerObservations:
		server.TLSConfig.MinVersion = tls.VersionTLS13
		if err := refreshProxyPublicationServer(server.TLSConfig, cfg.Listen, installationProxyWALOrigin); err != nil {
			return nil, nil, err
		}
		server.Handler, release, err = openWALPublicationAPI(ctx, ownerConfig)
		if err != nil {
			return nil, nil, err
		}
	case cfg.LocalController:
		server.Handler, release, err = openLocalWALPublicationAPI(ctx, ownerConfig, localSocket)
		if err != nil {
			return nil, nil, err
		}
	default:
		reader, observer, closeBackend, openErr := cfg.openBackend(ctx, ctx)
		if openErr != nil {
			return nil, nil, openErr
		}
		server.Handler, release, err = walauthority.NewManagedOwner(ctx, ownerConfig, reader, observer, closeBackend)
		if err != nil {
			_ = closeBackend()
			return nil, nil, err
		}
	}
	if activity == nil {
		return server, release, nil
	}
	stopActivity := activity.StartLogging(ctx)
	return server, func() error {
		stopActivity()
		return release()
	}, nil
}

func (c walOwnerConfiguration) backendOpener(live context.Context) func(context.Context) (walauthority.AdmissionReader, walauthority.StreamObserver, func() error, error) {
	return func(ctx context.Context) (walauthority.AdmissionReader, walauthority.StreamObserver, func() error, error) {
		return c.openBackend(ctx, live)
	}
}

func (c walOwnerConfiguration) openBackend(ctx, live context.Context) (walauthority.AdmissionReader, walauthority.StreamObserver, func() error, error) {
	if c.ControllerObservations || c.LocalController || c.Postgres == nil {
		return nil, nil, nil, errors.New("WAL publication API cannot open an observation backend")
	}
	if c.KindInstallation != nil {
		// Placement is per backend generation. Never mutate the template shared
		// by subsequent recovery attempts or concurrent readers.
		postgres := *c.Postgres
		c.Postgres = &postgres
		if err := c.loadKindWALPlacement(ctx); err != nil {
			return nil, nil, nil, err
		}
	}
	reader, err := c.openAdmissionReader(c.Timeout.Value())
	if err != nil {
		return nil, nil, nil, fmt.Errorf("configure WAL quorum: %w", err)
	}
	open := func(call context.Context) (walauthority.StreamObserver, func(), error) {
		observer, err := c.Postgres.open(call, reader, c.Profile)
		if err != nil {
			return nil, nil, err
		}
		return observer, observer.Close, nil
	}
	var observer walauthority.StreamObserver
	var closeObserver func()
	if c.assignmentController {
		// Retain the original admission reader and its high-water marks when
		// Kubelet replaces projected PostgreSQL TLS material.
		observer, closeObserver, err = walauthority.NewRotatingKindObserver(live, walTLSGeneration(kindWALGenesisMount), open)
	} else {
		observer, closeObserver, err = open(ctx)
	}
	if err != nil {
		_ = reader.Close()
		return nil, nil, nil, fmt.Errorf("configure PostgreSQL observation: %w", err)
	}
	return reader, observer, func() error {
		closeObserver()
		if reader.Close() != nil {
			return errors.New("could not close WAL quorum connections")
		}
		return nil
	}, nil
}

func (c walOwnerConfiguration) pinnedCallers() ([]walauthority.OwnerCaller, error) {
	callers := make([]walauthority.OwnerCaller, 0, len(c.AllowedCallers))
	for role, caller := range c.AllowedCallers {
		if !walauthority.ValidPinnedCallerRole(role) {
			return nil, errors.New("WAL owner has an unsupported additional caller role")
		}
		value := caller.SPKISHA256
		if caller.SPKISHA256File != "" {
			const path = "/var/run/iori/wal-owner/d5-signer-wal.spki.sha256"
			if value != "" || role != "leaseSigner" || caller.URI != "spiffe://iori-kind.local/ns/prt-iori/sa/iori-openbao-binding-lease" ||
				(!c.ControllerObservations && !c.LocalController) || c.Profile != walauthority.ProfileKindSingleNode || caller.SPKISHA256File != path {
				return nil, errors.New("invalid projected OpenBao lease signer WAL pin")
			}
			var err error
			value, err = readProjectedLeasePin(path)
			if err != nil {
				return nil, err
			}
		}
		pin, err := ownerFingerprint(value)
		if err != nil || pin == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(caller.URI) {
			return nil, errors.New("WAL owner additional callers require an exact SPIFFE URI and SHA-256 SPKI fingerprint")
		}
		callers = append(callers, walauthority.OwnerCaller{URI: caller.URI, SPKISHA256: pin, Role: role})
	}
	return callers, nil
}

type walOwnerAdmissionReader interface {
	walauthority.AdmissionReader
	Close() error
}

func (c walOwnerConfiguration) openAdmissionReader(timeout time.Duration) (walOwnerAdmissionReader, error) {
	if (c.Quorum == nil) == (c.Kubernetes == nil) {
		return nil, errors.New("select exactly one WAL admission source")
	}
	if c.Quorum != nil {
		return c.Quorum.open(c.InstallationID)
	}
	config := c.Kubernetes
	if !validMaterialPath(config.TokenFile) {
		return nil, errors.New("expected an absolute path to the Kubernetes identity token")
	}
	roots, err := LoadRoots(config.CAFile)
	if err != nil {
		return nil, err
	}
	return kubeobserve.NewWALAdmissionReader(kubeobserve.WALAdmissionConfig{
		Origin: config.Origin, RootCAs: roots, Namespace: config.Namespace, Name: config.Name,
		UID: config.UID, InstallationID: c.InstallationID, Profile: c.Profile, Timeout: timeout,
		Credentials: effectTokenFile(config.TokenFile, true),
	})
}

func (q walOwnerQuorum) open(installationID string) (*walauthority.EtcdAdmissionReader, error) {
	config, err := q.etcdConfig(installationID)
	if err != nil {
		return nil, err
	}
	return walauthority.NewEtcdAdmissionReader(config)
}

func (q walOwnerQuorum) etcdConfig(installationID string) (walauthority.EtcdConfig, error) {
	tlsConfig, err := q.TLS.Load()
	if err != nil {
		return walauthority.EtcdConfig{}, err
	}
	endpoints := make([]walauthority.EtcdEndpoint, 0, len(q.Endpoints))
	for _, endpoint := range q.Endpoints {
		fingerprint, err := ownerFingerprint(endpoint.CertificateSHA256)
		if err != nil {
			return walauthority.EtcdConfig{}, err
		}
		endpoints = append(endpoints, walauthority.EtcdEndpoint{
			Address: endpoint.Address, MemberID: endpoint.MemberID, CertificateSHA256: fingerprint,
		})
	}
	return walauthority.EtcdConfig{
		InstallationID: installationID, Key: q.Key, ClusterID: q.ClusterID, Endpoints: endpoints,
		RootCAs: tlsConfig.RootCAs, ClientCertificate: tlsConfig.Certificates[0], Timeout: q.Timeout.Value(),
	}, nil
}

func (p walOwnerPostgres) open(ctx context.Context, admission walOwnerAdmissionReader, profile walauthority.Profile) (*walauthority.PostgresObserver, error) {
	useCNPGCertificates := p.CNPGServerCertificateFile != "" || p.CNPGReplicationCertificateFile != ""
	if p.KindPlacement != nil && (profile != walauthority.ProfileKindSingleNode || !useCNPGCertificates ||
		p.CNPG == nil || !p.KindPlacement.Valid()) {
		return nil, errors.New("Kind WAL address recovery requires pinned CNPG placement and projected certificates")
	}
	var pins walauthority.KindCNPGCertificatePins
	if useCNPGCertificates {
		if profile != walauthority.ProfileKindSingleNode || p.CNPG == nil || !p.CNPG.Valid() {
			return nil, errors.New("projected CNPG certificate pins require the kind-single-node topology")
		}
		var err error
		pins, err = p.loadKindCNPGCertificatePins()
		if err != nil {
			return nil, err
		}
	}
	peers := make(map[walauthority.PeerIdentity]walauthority.PostgresPeerConfig, len(p.Peers))
	for id, peer := range p.Peers {
		database, err := (Database{DSNFile: peer.DSNFile, CAFile: peer.CAFile}).Load()
		if err != nil {
			return nil, err
		}
		identity := walauthority.PeerIdentity(id)
		config := walauthority.PostgresPeerConfig{Database: database}
		if useCNPGCertificates {
			config.CertificateSHA256 = pins.ServerSHA256
			if identity == p.CNPG.Standby.PeerIdentity {
				config.ReplicationClient = pins.ReplicationClient
			}
		} else {
			config.CertificateSHA256, err = ownerFingerprint(peer.CertificateSHA256)
			if err != nil {
				return nil, err
			}
			if client := peer.ReplicationClient; client != nil {
				config.ReplicationClient = walauthority.ReplicationClient{
					Role: client.Role, SubjectDN: client.SubjectDN, IssuerDN: client.IssuerDN, Serial: client.Serial,
				}
			}
		}
		peers[identity] = config
	}
	if p.CNPG != nil {
		reader, ok := admission.(walauthority.CNPGTopologyReader)
		if !ok {
			return nil, errors.New("CNPG PostgreSQL observation requires Kubernetes WAL admission")
		}
		if p.KindPlacement != nil {
			resolver, ok := reader.(walauthority.KindCNPGTopologyReader)
			if !ok {
				return nil, errors.New("Kind WAL recovery requires a live placement reader")
			}
			return walauthority.NewKindCNPGPostgresObserver(ctx, peers, p.MaxReplyAge.Value(), *p.CNPG, *p.KindPlacement, resolver)
		}
		return walauthority.NewCNPGPostgresObserverForProfile(ctx, peers, p.MaxReplyAge.Value(), *p.CNPG, reader, profile)
	}
	return walauthority.NewPostgresObserver(ctx, peers, p.MaxReplyAge.Value())
}

func (p walOwnerPostgres) loadKindCNPGCertificatePins() (walauthority.KindCNPGCertificatePins, error) {
	var pins walauthority.KindCNPGCertificatePins
	primary := p.Peers[string(p.CNPG.Primary.PeerIdentity)]
	standby := p.Peers[string(p.CNPG.Standby.PeerIdentity)]
	if len(p.Peers) != 2 || primary.CAFile == "" || primary.CAFile != standby.CAFile ||
		primary.CertificateSHA256 != "" || standby.CertificateSHA256 != "" ||
		primary.ReplicationClient != nil || standby.ReplicationClient != nil {
		return pins, errors.New("projected CNPG certificate pins require two peers sharing the installed CA and deriving both pins")
	}
	roots, err := LoadRoots(primary.CAFile)
	if err != nil {
		return pins, err
	}
	server, err := readMaterial(p.CNPGServerCertificateFile, maxCertificateSize, false)
	if err != nil {
		return pins, errors.New("could not read trusted CNPG server certificate")
	}
	replication, err := readMaterial(p.CNPGReplicationCertificateFile, maxCertificateSize, false)
	if err != nil {
		return pins, errors.New("could not read trusted CNPG replication certificate")
	}
	return walauthority.ReadKindCNPGCertificatePins(roots, server, replication, p.CNPG.Namespace, p.CNPG.ClusterName, time.Now())
}

func ownerFingerprint(value string) ([sha256.Size]byte, error) {
	var fingerprint [sha256.Size]byte
	if len(value) != hex.EncodedLen(len(fingerprint)) || value != strings.ToLower(value) {
		return fingerprint, errors.New("expected a lowercase SHA-256 certificate fingerprint")
	}
	if _, err := hex.Decode(fingerprint[:], []byte(value)); err != nil {
		return [sha256.Size]byte{}, errors.New("expected a lowercase SHA-256 certificate fingerprint")
	}
	return fingerprint, nil
}
