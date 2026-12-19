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
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const databaseOpenBaoTLSCertificate = "tls"

// The Kubernetes API and OpenBao require two independent projected tokens
// of iori-proxy. Only the Kubernetes API can serve the named TLS key.
type databaseDataProfileConfig struct {
	leaseEnrollment          *databaseServerEnrollment
	VaultPathPrefix          string                        `json:"vaultPathPrefix"`
	RootCAFile               string                        `json:"rootCAFile"`
	ServingCAFile            string                        `json:"servingCAFile"`
	ServingCertificateSource string                        `json:"servingCertificateSource,omitempty"`
	ServingCertificateFile   string                        `json:"servingCertificateFile,omitempty"`
	ClientCAFile             string                        `json:"clientCAFile"`
	KubernetesCAFile         string                        `json:"kubernetesCAFile"`
	KubernetesTokenFile      string                        `json:"kubernetesTokenFile"`
	ProbeTokenFile           string                        `json:"probeTokenFile"`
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
	anchors   map[string]string
}

func (c databaseDataProfileConfig) trust(ctx context.Context, upstream vaultRouteUpstream, budget time.Duration) (databaseDataTrust, error) {
	var none databaseDataTrust
	if ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	caFiles := [...]string{c.RootCAFile, c.ServingCAFile, c.ClientCAFile}
	paths := append(caFiles[:], c.KubernetesCAFile, c.KubernetesTokenFile, c.ProbeTokenFile,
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
	if !validMaterialPath(upstream.CAFile) || upstream.CAFile == c.KubernetesTokenFile || upstream.CAFile == c.ProbeTokenFile ||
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
	root, issuer, client := certificates[0], certificates[1], certificates[2]
	leaf, err := c.servingLeaf(ctx, origin, roots, issuer, root, budget)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	return databaseDataTrust{roots: roots, serverPin: sha256.Sum256(leaf.RawSubjectPublicKeyInfo),
		anchors: map[string]string{"root.crt": string(root), "d5-binding-client.ca.crt": string(client)}}, nil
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

func (c databaseDataProfileConfig) profile(ctx context.Context, cfg vaultWorkloadRouteConfiguration) (OpenDatabaseDataProfile, error) {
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
	pod, uid := os.Getenv("IORI_PROXY_POD_NAME"), os.Getenv("IORI_PROXY_POD_UID")
	if pod == "" || uid == "" {
		return nil, errors.New("database delivery requires the downward API identity of iori-proxy")
	}
	if _, err := c.trust(ctx, cfg.Vault, budget); err != nil {
		return nil, err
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
		certs, err := kindidentity.NewBaoDatabaseDataCertificateSource(kindidentity.BaoDatabaseDataCertificateSourceConfig{
			KubernetesCAFile: c.KubernetesCAFile, KubernetesTokenFile: c.KubernetesTokenFile, PodName: pod, PodUID: uid, Anchors: trust.anchors})
		if err != nil {
			return none, nil, dborderowner.ErrUnavailable
		}
		probes, err := kindidentity.NewBaoDatabaseDataProbeCredentials(kindidentity.BaoDatabaseDataProbeCredentialsConfig{
			Scope: scope, Vault: vault, RootCAs: trust.roots, ServerSPKISHA256: trust.serverPin, ProjectedTokenPath: c.ProbeTokenFile, VaultPathPrefix: c.VaultPathPrefix})
		if err != nil {
			certs.Close()
			return none, nil, dborderowner.ErrUnavailable
		}
		closeProfile := sync.OnceFunc(func() { probes.Close(); certs.Close() })
		if ctx.Err() != nil {
			closeProfile()
			return none, nil, dborderowner.ErrUnavailable
		}
		return dborderowner.OpenBaoDatabaseDataIssuerConfig{
			Scope: scope, Vault: vault, VaultPathPrefix: c.VaultPathPrefix, PrimaryVaultNamespace: primary.Namespace,
			ServerSPKISHA256: trust.serverPin, ResolveEnrollment: lease.ResolveEnrollment,
			LoadCertificate: certs.LoadCertificate, ReadCredential: probes.ReadCredential, LeasePublicKey: lease.PublicKey(), ReadLease: lease.ReadLease,
		}, closeProfile, nil
	}, nil
}
