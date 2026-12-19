//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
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

// The Kubernetes API and OpenBao require two independent projected tokens
// of iori-proxy. Only the Kubernetes API can serve the named TLS key.
type databaseDataProfileConfig struct {
	VaultPathPrefix        string                        `json:"vaultPathPrefix"`
	RootCAFile             string                        `json:"rootCAFile"`
	ServingCAFile          string                        `json:"servingCAFile"`
	ServingCertificateFile string                        `json:"servingCertificateFile"`
	ClientCAFile           string                        `json:"clientCAFile"`
	KubernetesCAFile       string                        `json:"kubernetesCAFile"`
	KubernetesTokenFile    string                        `json:"kubernetesTokenFile"`
	ProbeTokenFile         string                        `json:"probeTokenFile"`
	Lease                  DatabaseDataLeaseClientConfig `json:"lease"`
}

type databaseDataTrust struct {
	roots     *x509.CertPool
	serverPin [sha256.Size]byte
	anchors   map[string]string
}

func (c databaseDataProfileConfig) trust(upstream vaultRouteUpstream) (databaseDataTrust, error) {
	var none databaseDataTrust
	paths := []string{c.RootCAFile, c.ServingCAFile, c.ServingCertificateFile, c.ClientCAFile, c.KubernetesCAFile,
		c.KubernetesTokenFile, c.ProbeTokenFile, c.Lease.ClientKeyFile, c.Lease.ClientCertificateFile,
		c.Lease.LeasePublicKeyFile, c.Lease.ServingCertificateFile}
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
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return none, dborderowner.ErrInvalid
	}
	roots, err := LoadRoots(upstream.CAFile)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	var certificates [4][]byte
	for i, path := range paths[:4] {
		certificates[i], err = readMaterial(path, maxCertificateSize, false)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
	}
	root, issuer, chain, client := certificates[0], certificates[1], certificates[2], certificates[3]
	now := time.Now()
	leaf, err := kindidentity.OpenBaoServingCertificate(chain, issuer, root, now)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	intermediates := x509.NewCertPool()
	if !intermediates.AppendCertsFromPEM(issuer) {
		return none, dborderowner.ErrUnavailable
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: origin.Hostname(), Roots: roots, Intermediates: intermediates,
		CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return none, dborderowner.ErrUnavailable
	}
	return databaseDataTrust{roots: roots, serverPin: sha256.Sum256(leaf.RawSubjectPublicKeyInfo),
		anchors: map[string]string{"root.crt": string(root), "d5-binding-client.ca.crt": string(client)}}, nil
}

func (c databaseDataProfileConfig) profile(cfg vaultWorkloadRouteConfiguration) (OpenDatabaseDataProfile, error) {
	if cfg.NativeObservation == nil || len(cfg.NativeObservation.DatabaseMounts) != 1 || cfg.InstallationID == "" {
		return nil, dborderowner.ErrInvalid
	}
	mount := cfg.NativeObservation.DatabaseMounts[0]
	primary := vaultkv.Endpoint{Origin: cfg.Vault.Origin, Namespace: cfg.Vault.Namespace, KVMount: cfg.Vault.KVMount, AuthMode: vaultkv.AuthProtectedOAuth}
	prefix := workloaddelivery.Reference{Path: c.VaultPathPrefix, Version: "1"}
	if primary.Validate() != nil || !workloaddelivery.ValidDatabaseMounts(primary, []string{mount}) ||
		!prefix.Valid() || !strings.HasPrefix(c.VaultPathPrefix, mount+"/data/") || cfg.Timeout.Value() <= 0 {
		return nil, dborderowner.ErrInvalid
	}
	pod, uid := os.Getenv("IORI_PROXY_POD_NAME"), os.Getenv("IORI_PROXY_POD_UID")
	if pod == "" || uid == "" {
		return nil, errors.New("database delivery requires the downward API identity of iori-proxy")
	}
	if _, err := c.trust(cfg.Vault); err != nil {
		return nil, err
	}
	return func(ctx context.Context, scope dborderowner.Scope) (dborderowner.OpenBaoDatabaseDataIssuerConfig, func(), error) {
		var none dborderowner.OpenBaoDatabaseDataIssuerConfig
		if ctx == nil || ctx.Err() != nil || scope.InstallationID != cfg.InstallationID || !validDatabaseMetadataScope(scope) {
			return none, nil, dborderowner.ErrUnavailable
		}
		// Re-read projected trust and lease credentials on every attempt.
		trust, err := c.trust(cfg.Vault)
		if err != nil {
			return none, nil, err
		}
		a := scope.Address
		vault := primary
		vault.KVMount = mount
		vault.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
		lease, err := OpenDatabaseDataLeaseClient(c.Lease, scope, cfg.Timeout.Value())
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
