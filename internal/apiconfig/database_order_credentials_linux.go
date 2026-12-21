//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const databaseOpenBaoTLSCertificate = "tls"

// The proxy authenticates the OpenBao peer and the lease owner. The client
// certificate, Kubernetes connection and probe credentials stay on the controller.
type databaseDataProfileConfig struct {
	leaseEnrollment          *databaseServerEnrollment
	VaultPathPrefix          string                        `json:"vaultPathPrefix"`
	RootCAFile               string                        `json:"rootCAFile"`
	ServingCAFile            string                        `json:"servingCAFile"`
	ServingCertificateSource string                        `json:"servingCertificateSource,omitempty"`
	ServingCertificateFile   string                        `json:"servingCertificateFile,omitempty"`
	Lease                    DatabaseDataLeaseClientConfig `json:"lease"`
}

func (c databaseDataProfileConfig) leaseMaterial() string {
	if c.leaseEnrollment != nil {
		return c.leaseEnrollment.pinFile
	}
	return c.Lease.ServingCertificateFile
}

type databaseDataTrust struct {
	roots     *x509.CertPool
	serverPin [sha256.Size]byte
}

func (c databaseDataProfileConfig) trust(ctx context.Context, upstream vaultRouteUpstream, budget time.Duration) (databaseDataTrust, error) {
	var none databaseDataTrust
	if ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	caFiles := [...]string{c.RootCAFile, c.ServingCAFile}
	paths := append(caFiles[:],
		c.Lease.ClientKeyFile, c.Lease.ClientCertificateFile,
		c.Lease.LeasePublicKeyFile, c.leaseMaterial())
	switch c.ServingCertificateSource {
	case "", "file":
		paths = append(paths, c.ServingCertificateFile)
	case databaseOpenBaoTLSCertificate:
		if c.ServingCertificateFile != "" || budget <= 0 || budget > vaultkv.MaxOperationTime {
			return none, dborderowner.ErrInvalid
		}
	default:
		return none, dborderowner.ErrInvalid
	}
	seen := make(map[string]bool, len(paths))
	for _, path := range paths {
		if !validMaterialPath(path) || seen[path] {
			return none, dborderowner.ErrInvalid
		}
		seen[path] = true
	}
	if !validMaterialPath(upstream.CAFile) ||
		upstream.CAFile == c.Lease.ClientKeyFile || upstream.Namespace != "" || upstream.OpenBao == nil {
		return none, dborderowner.ErrInvalid
	}
	origin, err := url.Parse(upstream.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || origin.Path != "" ||
		origin.RawQuery != "" || origin.ForceQuery || strings.Contains(upstream.Origin, "#") || strings.HasSuffix(origin.Host, ":") {
		return none, dborderowner.ErrInvalid
	}
	roots, err := LoadRoots(upstream.CAFile)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	var certificates [len(caFiles)][]byte
	for i, path := range caFiles {
		certificates[i], err = readMaterial(path, maxCertificateSize, false)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
	}
	root, issuer := certificates[0], certificates[1]
	leaf, err := c.servingLeaf(ctx, origin, roots, issuer, root, budget)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	return databaseDataTrust{roots: roots, serverPin: sha256.Sum256(leaf.RawSubjectPublicKeyInfo)}, nil
}

func (c databaseDataProfileConfig) servingLeaf(ctx context.Context, origin *url.URL, roots *x509.CertPool, issuer, root []byte, budget time.Duration) (*x509.Certificate, error) {
	if c.ServingCertificateSource == databaseOpenBaoTLSCertificate {
		port := origin.Port()
		if port == "" {
			port = "443"
		}
		ctx, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		host := origin.Hostname()
		return databaseOpenBaoServingPeer(ctx, net.JoinHostPort(host, port), host, roots, issuer, root)
	}
	chain, err := readMaterial(c.ServingCertificateFile, maxCertificateSize, false)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	leaf, err := kindidentity.OpenBaoServingCertificate(chain, issuer, root, now)
	if err != nil {
		return nil, err
	}
	intermediates := x509.NewCertPool()
	if !intermediates.AppendCertsFromPEM(issuer) {
		return nil, dborderowner.ErrUnavailable
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: origin.Hostname(), Roots: roots, Intermediates: intermediates,
		CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return nil, err
	}
	return leaf, nil
}

func databaseOpenBaoServingPeer(ctx context.Context, address, host string, roots *x509.CertPool, issuer, root []byte) (*x509.Certificate, error) {
	// The effective transport trust must be the single projected OpenBao issuer.
	dedicated := x509.NewCertPool()
	if !dedicated.AppendCertsFromPEM(issuer) || !dedicated.Equal(roots) {
		return nil, dborderowner.ErrUnavailable
	}
	// A fresh direct handshake obtains the public chain before any credentials
	// are opened. The listener presents its leaf and the working intermediate.
	dialer := tls.Dialer{Config: &tls.Config{RootCAs: dedicated, ServerName: host, MinVersion: tls.VersionTLS13}}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	peer := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(peer) != 2 {
		return nil, dborderowner.ErrUnavailable
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer[0].Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer[1].Raw})...)
	leaf, err := kindidentity.OpenBaoServingCertificate(chain, issuer, root, time.Now())
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return leaf, nil
}

func (c databaseDataProfileConfig) profile(cfg vaultWorkloadRouteConfiguration, client *workloadObservationClient) (OpenDatabaseDataProfile, error) {
	if cfg.NativeObservation == nil || len(cfg.NativeObservation.DatabaseMounts) != 1 || cfg.InstallationID == "" {
		return nil, dborderowner.ErrInvalid
	}
	mount := cfg.NativeObservation.DatabaseMounts[0]
	primary := vaultkv.Endpoint{Origin: cfg.Vault.Origin, Namespace: cfg.Vault.Namespace, KVMount: cfg.Vault.KVMount, AuthMode: vaultkv.AuthProtectedOAuth}
	prefix := workloaddelivery.Reference{Path: c.VaultPathPrefix, Version: "1"}
	budget := cfg.Timeout.Value()
	if primary.Validate() != nil || !workloaddelivery.ValidDatabaseMounts(primary, []string{mount}) ||
		!prefix.Valid() || !strings.HasPrefix(c.VaultPathPrefix, mount+"/data/") || budget <= 0 {
		return nil, dborderowner.ErrInvalid
	}
	if mount != databaseLoginMount || primary.Origin != databaseLoginOrigin || primary.Namespace != "" || c.VaultPathPrefix != databaseLoginPrefix {
		return nil, dborderowner.ErrInvalid
	}
	if client == nil || client.exchangeLogin == nil {
		return nil, dborderowner.ErrUnavailable
	}
	return func(ctx context.Context, scope dborderowner.Scope) (dborderowner.OpenBaoDatabaseDataIssuerConfig, func(), error) {
		var none dborderowner.OpenBaoDatabaseDataIssuerConfig
		if ctx == nil || ctx.Err() != nil || scope.InstallationID != cfg.InstallationID || !validDatabaseMetadataScope(scope) {
			return none, nil, dborderowner.ErrUnavailable
		}
		// Refresh the serving pin, projected trust and lease credentials for the attempt.
		trust, err := c.trust(ctx, cfg.Vault, budget)
		if err != nil {
			return none, nil, err
		}
		a := scope.Address
		vault := primary
		vault.KVMount = mount
		vault.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
		lease, err := openDatabaseDataLeaseClient(c.Lease, scope, budget, c.leaseEnrollment)
		if err != nil {
			return none, nil, dborderowner.ErrUnavailable
		}
		return dborderowner.OpenBaoDatabaseDataIssuerConfig{
			Scope: scope, Vault: vault, VaultPathPrefix: c.VaultPathPrefix, PrimaryVaultNamespace: primary.Namespace,
			ServerSPKISHA256: trust.serverPin, ResolveEnrollment: lease.ResolveEnrollment,
			ControllerLogin: client.loginDatabase, LeasePublicKey: lease.PublicKey(), ReadLease: lease.ReadLease,
		}, nil, nil
	}, nil
}
