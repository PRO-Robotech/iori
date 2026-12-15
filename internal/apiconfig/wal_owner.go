// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type walOwnerConfiguration struct {
	Version        int                 `json:"version"`
	InstallationID string              `json:"installationId"`
	CallerURI      string              `json:"callerUri"`
	Timeout        Duration            `json:"timeout"`
	Listen         ControllerListener  `json:"listen"`
	Quorum         *walOwnerQuorum     `json:"quorum,omitempty"`
	Kubernetes     *walOwnerKubernetes `json:"kubernetes,omitempty"`
	Postgres       walOwnerPostgres    `json:"postgres"`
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
	MaxReplyAge Duration                   `json:"maxReplyAge"`
	Peers       map[string]walPeer         `json:"peers"`
	CNPG        *walauthority.CNPGTopology `json:"cnpg,omitempty"`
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

// OpenWALOwner assembles the independent operator's mTLS listener using an
// exact-key admission reader and read-only PostgreSQL connections.
func OpenWALOwner(ctx context.Context, path string) (*http.Server, func() error, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted WAL owner configuration")
	}
	defer clear(raw)
	var cfg walOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "WAL owner configuration"); err != nil {
		return nil, nil, err
	}
	timeout := cfg.Timeout.Value()
	if cfg.Version != 1 || timeout <= 0 || timeout > 3*time.Second {
		return nil, nil, errors.New("WAL owner configuration requires version 1 and a timeout up to 3s")
	}
	server, err := ownerListener(cfg.Listen, "WAL owner", timeout)
	if err != nil {
		return nil, nil, err
	}
	reader, err := cfg.openAdmissionReader(timeout)
	if err != nil {
		return nil, nil, fmt.Errorf("configure WAL quorum: %w", err)
	}
	observer, err := cfg.Postgres.open(ctx, reader)
	if err != nil {
		_ = reader.Close()
		return nil, nil, fmt.Errorf("configure PostgreSQL observation: %w", err)
	}
	closeOwner := func() error {
		defer observer.Close()
		if reader.Close() != nil {
			return errors.New("could not close WAL quorum connections")
		}
		return nil
	}
	handler, err := walauthority.NewOwner(walauthority.OwnerConfig{
		InstallationID: cfg.InstallationID, CallerURI: cfg.CallerURI, Timeout: timeout,
	}, reader, observer)
	if err != nil {
		_ = closeOwner()
		return nil, nil, err
	}
	server.Handler = handler
	return server, closeOwner, nil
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
		UID: config.UID, InstallationID: c.InstallationID, Timeout: timeout,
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

func (p walOwnerPostgres) open(ctx context.Context, admission walOwnerAdmissionReader) (*walauthority.PostgresObserver, error) {
	peers := make(map[walauthority.PeerIdentity]walauthority.PostgresPeerConfig, len(p.Peers))
	for id, peer := range p.Peers {
		fingerprint, err := ownerFingerprint(peer.CertificateSHA256)
		if err != nil {
			return nil, err
		}
		database, err := (Database{DSNFile: peer.DSNFile, CAFile: peer.CAFile}).Load()
		if err != nil {
			return nil, err
		}
		config := walauthority.PostgresPeerConfig{Database: database, CertificateSHA256: fingerprint}
		if client := peer.ReplicationClient; client != nil {
			config.ReplicationClient = walauthority.ReplicationClient{
				Role: client.Role, SubjectDN: client.SubjectDN, IssuerDN: client.IssuerDN, Serial: client.Serial,
			}
		}
		peers[walauthority.PeerIdentity(id)] = config
	}
	if p.CNPG != nil {
		reader, ok := admission.(walauthority.CNPGTopologyReader)
		if !ok {
			return nil, errors.New("CNPG PostgreSQL observation requires Kubernetes WAL admission")
		}
		return walauthority.NewCNPGPostgresObserver(ctx, peers, p.MaxReplyAge.Value(), *p.CNPG, reader)
	}
	return walauthority.NewPostgresObserver(ctx, peers, p.MaxReplyAge.Value())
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
