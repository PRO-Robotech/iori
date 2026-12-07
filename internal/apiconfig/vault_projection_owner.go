// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

type vaultProjectionOwnerConfig struct {
	Version        int                   `json:"version"`
	InstallationID string                `json:"installationId"`
	Timeout        Duration              `json:"timeout"`
	Database       Database              `json:"database"`
	WAL            WALConfig             `json:"wal"`
	Authority      ReadOwner             `json:"candidateAuthority"`
	Vault          projectionOwnerVault  `json:"vault"`
	Proof          *projectionOwnerProof `json:"proof,omitempty"`
	CatalogFile    string                `json:"catalogFile,omitempty"`
}

type projectionOwnerVault struct {
	Origin               string                            `json:"origin"`
	Namespace            string                            `json:"namespace"`
	KVMount              string                            `json:"kvMount"`
	CAFile               string                            `json:"caFile"`
	MetadataTokenFile    string                            `json:"metadataTokenFile"`
	ProfileReadTokenFile string                            `json:"profileReadTokenFile"`
	ProfileDigest        string                            `json:"profileDigest"`
	Profile              vaultprojection.VaultOAuthProfile `json:"profile"`
	SubjectEntityIDs     map[string]string                 `json:"subjectEntityIds"`
}

type projectionOwnerProof struct {
	Listen     ControllerListener `json:"listen"`
	Audience   string             `json:"audience"`
	Callers    []string           `json:"callers"`
	SigningKey VaultMetadataKey   `json:"signingKey"`
}

// OpenVaultProjectionProofOwner opens only the read-only service and its
// dedicated database role. It never initiates native Vault changes.
func OpenVaultProjectionProofOwner(ctx context.Context, path string) (*http.Server, func(), error) {
	cfg, err := loadVaultProjectionOwner(path)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Proof == nil || cfg.CatalogFile != "" {
		return nil, nil, errors.New("Vault proof owner requires only a proof listener configuration")
	}
	proof := cfg.Proof
	server, err := ownerListener(proof.Listen, "Vault projection proof owner", cfg.Timeout.Value())
	if err != nil {
		return nil, nil, err
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	transport, err := cfg.candidateAuthorityTransport(proof.Callers)
	if err != nil {
		return nil, nil, err
	}
	candidates, err := vaultgrant.NewProjectionAuthorityClient(transport)
	if err != nil {
		return nil, nil, err
	}
	seed, err := readMaterial(proof.SigningKey.SeedFile, ed25519.SeedSize, true)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, nil, errors.New("Vault projection proof requires a trusted 32-byte signing seed")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	native, err := cfg.openNative()
	if err != nil {
		return nil, nil, err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		native.Close()
		return nil, nil, err
	}
	wal, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		native.Close()
		return nil, nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	journal, err := vaultprojection.OpenPostgresReader(startup, database, wal)
	if err != nil {
		native.Close()
		return nil, nil, err
	}
	closeOwner := func() { journal.Close(); native.Close() }
	reader, err := vaultprojection.NewReader(cfg.projectionConfig(), journal, native)
	if err == nil {
		server.Handler, err = vaultgrant.NewProtectedProjectionHandler(vaultgrant.ProtectedProjectionHandlerConfig{
			InstallationID: cfg.InstallationID, ProfileDigest: cfg.Vault.ProfileDigest, Audience: proof.Audience,
			Callers: proof.Callers, SigningKey: vaultgrant.SigningKey{Issuer: proof.SigningKey.Issuer, KeyID: proof.SigningKey.KeyID, Key: key},
		}, candidates, reader)
	}
	if err != nil {
		closeOwner()
		return nil, nil, err
	}
	return server, closeOwner, nil
}

// ReconcileVaultProjection applies one complete catalog from the external
// provisioner. Failure for one identity leaves its proof closed and the pass
// continues for the other declared identities.
func ReconcileVaultProjection(ctx context.Context, path string) error {
	cfg, err := loadVaultProjectionOwner(path)
	if err != nil {
		return err
	}
	if cfg.Proof != nil || cfg.CatalogFile == "" {
		return errors.New("Vault projection writer requires a candidate catalog and no proof listener")
	}
	var catalog vaultprojection.Catalog
	raw, err := readMaterial(cfg.CatalogFile, 1<<20, false)
	if err != nil {
		return errors.New("could not read the Vault projection candidate catalog")
	}
	if err := decodeStrictJSON(raw, &catalog, "Vault projection candidate catalog"); err != nil {
		return err
	}
	transport, err := cfg.candidateAuthorityTransport(nil)
	if err != nil {
		return err
	}
	candidateAuthority, err := vaultgrant.NewProjectionAuthorityClient(transport)
	if err != nil {
		return err
	}
	discovery, err := vaultgrant.NewPendingProjectionClient(transport)
	if err != nil {
		return err
	}
	config := cfg.projectionConfig()
	source, err := vaultprojection.NewCatalogSource(config, catalog, cfg.Vault.SubjectEntityIDs, candidateAuthority, discovery)
	if err != nil {
		return err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return err
	}
	wal, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		return err
	}
	native, err := cfg.openNative()
	if err != nil {
		return err
	}
	defer native.Close()
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	journal, err := vaultprojection.OpenPostgresJournal(startup, database, wal)
	cancel()
	if err != nil {
		return err
	}
	defer journal.Close()
	writer, err := vaultprojection.NewReconciler(config, journal, native, source)
	if err != nil {
		return err
	}
	var failures []error
	for _, key := range source.Keys() {
		if ctx.Err() != nil {
			return errors.Join(append(failures, ctx.Err())...)
		}
		if _, err := writer.Reconcile(ctx, key); err != nil {
			failures = append(failures, fmt.Errorf("Vault projection for %s: %w", key.SubjectID, err))
		}
	}
	return errors.Join(failures...)
}

func loadVaultProjectionOwner(path string) (vaultProjectionOwnerConfig, error) {
	var cfg vaultProjectionOwnerConfig
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return cfg, errors.New("could not read trusted Vault projection owner configuration")
	}
	defer clear(raw)
	if err := decodeStrictJSON(raw, &cfg, "Vault projection owner configuration"); err != nil {
		return cfg, err
	}
	if cfg.Version != 1 || cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > 3*time.Second {
		return cfg, errors.New("Vault projection owner requires version 1 and a timeout up to 3s")
	}
	return cfg, nil
}

func (c vaultProjectionOwnerConfig) candidateAuthorityTransport(reserved []string) (ownerhttp.Config, error) {
	walTrust, err := c.WAL.Owner.TLS.Load()
	if err != nil {
		return ownerhttp.Config{}, errors.New("cannot load Vault projection WAL identity")
	}
	walCert := walTrust.Certificates[0]
	if walCert.Leaf == nil || len(walCert.Leaf.URIs) != 1 || !ownerhttp.ValidPeerURI(walCert.Leaf.URIs[0].String()) ||
		c.WAL.Owner.PeerURI == c.Authority.PeerURI {
		return ownerhttp.Config{}, errors.New("Vault projection requires independent candidate authority and WAL peers")
	}
	return loadWorkloadOwnerTransport(c.Authority, c.Timeout.Value(), append(reserved, walCert.Leaf.URIs[0].String())...)
}

func (c vaultProjectionOwnerConfig) projectionConfig() vaultprojection.Config {
	return vaultprojection.Config{InstallationID: c.InstallationID, ProfileDigest: c.Vault.ProfileDigest,
		Endpoint: vaultkv.Endpoint{Origin: c.Vault.Origin, Namespace: c.Vault.Namespace, KVMount: c.Vault.KVMount, AuthMode: vaultkv.AuthProtectedOAuth}}
}

func (c vaultProjectionOwnerConfig) openNative() (*vaultprojection.VaultMetadataClient, error) {
	profile := c.projectionConfig()
	ca, err := LoadRoots(c.Vault.CAFile)
	if err != nil {
		return nil, errors.New("cannot load Vault projection upstream CA")
	}
	metadataToken, err := readMaterial(c.Vault.MetadataTokenFile, 16<<10, true)
	defer clear(metadataToken)
	if err != nil {
		return nil, errors.New("cannot load Vault projection metadata token")
	}
	profileToken, err := readMaterial(c.Vault.ProfileReadTokenFile, 16<<10, true)
	defer clear(profileToken)
	if err != nil {
		return nil, errors.New("cannot load Vault OAuth configuration read token")
	}
	return vaultprojection.NewVaultMetadataClient(vaultprojection.VaultMetadataConfig{
		Endpoint: profile.Endpoint, RootCAs: ca, Timeout: c.Timeout.Value(),
		Token: string(bytes.TrimSpace(metadataToken)), ProfileReadToken: string(bytes.TrimSpace(profileToken)),
		InstallationID: profile.InstallationID, ProfileDigest: profile.ProfileDigest, Profile: c.Vault.Profile,
		SubjectEntityIDs: c.Vault.SubjectEntityIDs,
	})
}
