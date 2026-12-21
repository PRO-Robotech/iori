// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	"github.com/PRO-Robotech/iori/internal/workloadreadback"
)

type installationObservationConfiguration struct {
	Version                 int                             `json:"version"`
	FenceConfigFile         string                          `json:"fenceConfigFile"`
	WorkloadGuardConfigFile string                          `json:"workloadGuardConfigFile"`
	Database                Database                        `json:"database"`
	Sampler                 installationObservationListener `json:"sampler"`
	Readback                installationObservationListener `json:"readback"`
}

type installationObservationListener struct {
	Listen     ControllerListener `json:"listen"`
	CallerURIs []string           `json:"callerUris"`
}

// OpenInstallationObservation assembles two mTLS endpoints in one proxy. The
// controller can start samples on the first endpoint. API and controller
// readback credentials can select the persisted snapshots on the second.
func OpenInstallationObservation(ctx context.Context, path string) (sample, reader *http.Server, release func(), err error) {
	cfg, err := loadInstallationObservationConfiguration(path)
	if err != nil {
		return nil, nil, nil, err
	}
	fenceConfig, err := loadKubernetesReadbackConfiguration(cfg.FenceConfigFile)
	if err != nil {
		return nil, nil, nil, err
	}
	if _, err := fenceConfig.readerURIs(); err != nil {
		return nil, nil, nil, err
	}
	guard, err := loadVaultWorkloadRouteConfiguration(cfg.WorkloadGuardConfigFile)
	if err != nil {
		return nil, nil, nil, err
	}
	fence := fenceConfig.Fence
	if fence == nil || guard.NativeObservation == nil || guard.InstallationID != fenceConfig.InstallationID ||
		guard.NativeObservation.TargetID != fenceConfig.TargetID || guard.Proof.ClusterID != fence.Install.ClusterID ||
		(fenceConfig.ControllerObservations != nil && guard.NativeObservation.WorkloadFenceConfigFile != cfg.FenceConfigFile) ||
		(fenceConfig.Kubernetes != nil && (guard.NativeObservation.WorkloadFenceConfigFile != "" || guard.NativeObservation.Kubernetes.Origin != fenceConfig.Kubernetes.Origin)) {
		return nil, nil, nil, errors.New("installation observation requires the same installed native workload guard and Kubernetes fence")
	}
	budget := fenceConfig.Timeout.Value()
	sample, reader, peers, identities, err := cfg.openListeners(budget)
	if err != nil {
		return nil, nil, nil, err
	}
	guardRoots, err := LoadRoots(guard.NativeObservation.Kubernetes.CAFile)
	if err != nil {
		return nil, nil, nil, errors.New("installation observation requires the installed Kubernetes API CA")
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, nil, err
	}
	journalDatabase, err := fence.Database.Load()
	if err != nil {
		return nil, nil, nil, err
	}
	observed, journal := database.ConnConfig, journalDatabase.ConnConfig
	if observed.User != "iori_workload_readback" || journal.User != "iori_workload_fence_reader" ||
		observed.Database != journal.Database || observed.Host != journal.Host || observed.Port != journal.Port ||
		len(observed.Fallbacks) != 0 || len(journal.Fallbacks) != 0 {
		return nil, nil, nil, errors.New("installation observation requires its separate iori_workload_readback login on the journal's PostgreSQL endpoint")
	}
	wal, err := fence.WAL.load(fenceConfig.InstallationID)
	if err != nil {
		return nil, nil, nil, err
	}

	journalReader, facts, closeJournal, err := fenceConfig.openInstallationFenceReader(ctx, guardRoots)
	if err != nil {
		return nil, nil, nil, err
	}
	closeOwners := []func(){closeJournal}
	closeAll := sync.OnceFunc(func() {
		for i := len(closeOwners) - 1; i >= 0; i-- {
			closeOwners[i]()
		}
	})
	defer func() {
		if err != nil {
			closeAll()
		}
	}()

	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snapshots, err := workloadreadback.OpenPostgresStore(startup, database, wal)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open installation workload snapshot store: %w", err)
	}
	closeOwners = append(closeOwners, snapshots.Close)
	// The observer uses the guard's trusted native selection, without opening
	// its server or using the credential for incoming guard operations.
	route, _, err := guard.proofTrust()
	if err != nil {
		return nil, nil, nil, err
	}
	endpoint, err := guard.observationEndpoint(route.Endpoint)
	if err != nil {
		return nil, nil, nil, err
	}
	profile := protectedObservationProfile{ID: guard.Proof.ProfileID, Digest: guard.Proof.ProfileDigest, VaultAudience: guard.Kaname.Audience}
	native, err := guard.NativeObservation.open(ctx, guard.InstallationID, guard.Proof.ClusterID, guard.KanameIssuer,
		profile, endpoint, budget, peers, identities)
	if err != nil {
		return nil, nil, nil, err
	}
	closeOwners = append(closeOwners, native.close)
	if native.workloadFacts != facts {
		return nil, nil, nil, errors.New("workload guard and installation fence require one observation source")
	}
	sample.Handler, err = rolloutbridge.NewInstallationOrdinarySampleHandler(fenceConfig.InstallationID, fenceConfig.TargetID,
		cfg.Sampler.CallerURIs[0], installationOrdinarySampleServerTimeout, journalReader.AllowsAddress,
		func(ctx context.Context, pin rolloutbridge.OrdinarySamplePin, scope statusevidence.Scope) (*workloadobservation.SnapshotSampler, error) {
			return native.ordinarySampler(ctx, journalReader, pin, scope)
		}, snapshots)
	if err != nil {
		return nil, nil, nil, err
	}
	verifyDrain := facts.verifyDrain
	if facts == nil {
		verifyDrain = native.materialReader.VerifyOrdinaryDeploymentDrain
	}
	readSuspension := func(ctx context.Context, query effectreadback.WorkloadSuspensionQuery) (time.Time, error) {
		return journalReader.ObserveSuspension(ctx, query.Scope.Address, ordinaryObservationPair(query.Scope), query.ComponentID,
			verifyDrain)
	}
	reader.Handler, err = effectreadback.NewInstallationWorkloadOwner(fenceConfig.InstallationID, fenceConfig.TargetID,
		cfg.Readback.CallerURIs, budget, journalReader.AllowsAddress, snapshots, native.ordinaryProfiles(journalReader), readSuspension)
	if err != nil {
		return nil, nil, nil, err
	}
	return sample, reader, closeAll, nil
}

func loadInstallationObservationConfiguration(path string) (installationObservationConfiguration, error) {
	var cfg installationObservationConfiguration
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return cfg, errors.New("could not read trusted installation observation configuration")
	}
	defer clear(raw)
	if err := decodeStrictJSON(raw, &cfg, "installation observation configuration"); err != nil {
		return cfg, err
	}
	if cfg.Version != 1 || !validMaterialPath(cfg.FenceConfigFile) || !validMaterialPath(cfg.WorkloadGuardConfigFile) ||
		cfg.FenceConfigFile == path || cfg.WorkloadGuardConfigFile == path || cfg.FenceConfigFile == cfg.WorkloadGuardConfigFile ||
		cfg.Sampler.Listen.Address == cfg.Readback.Listen.Address ||
		len(cfg.Sampler.CallerURIs) != 1 || len(cfg.Readback.CallerURIs) != 2 {
		return cfg, errors.New("installation observation requires version 1, two native upstream configurations and independent sampler and readback listeners")
	}
	return cfg, nil
}

func (cfg installationObservationConfiguration) openListeners(budget time.Duration) (*http.Server, *http.Server, []string, []vaultRouteIdentity, error) {
	sample, err := cfg.Sampler.open("ordinary workload sampler", budget)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	sample.WriteTimeout = installationOrdinarySampleWriteTimeout
	reader, err := cfg.Readback.open("workload status readback", budget)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	samplerCertificate, readbackCertificate := &sample.TLSConfig.Certificates[0], &reader.TLSConfig.Certificates[0]
	peers := append(slices.Clone(cfg.Sampler.CallerURIs), cfg.Readback.CallerURIs...)
	identities := []vaultRouteIdentity{
		{samplerCertificate, x509.ExtKeyUsageServerAuth},
		{readbackCertificate, x509.ExtKeyUsageServerAuth},
	}
	installedProxy := cfg.Sampler.Listen.Address == ":17443" && cfg.Readback.Listen.Address == ":18443" &&
		len(cfg.Sampler.CallerURIs) == 1 && cfg.Sampler.CallerURIs[0] == installationControllerProxyURI &&
		len(cfg.Readback.CallerURIs) == 2 && slices.Contains(cfg.Readback.CallerURIs, installationControllerProxyURI) &&
		slices.Contains(cfg.Readback.CallerURIs, installationAPIProxyURI)
	if installedProxy {
		if !bytes.Equal(samplerCertificate.Certificate[0], readbackCertificate.Certificate[0]) ||
			!sample.TLSConfig.ClientCAs.Equal(reader.TLSConfig.ClientCAs) {
			return nil, nil, nil, nil, errors.New("installation observation requires the same installed proxy certificate and client CA for sampler and readback")
		}
		// Both listeners reserve the same material. Each retains its own caller allowlist.
		peers, identities = slices.Clone(cfg.Readback.CallerURIs), identities[:1]
	}
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("installation observation listener identities: %w", err)
	}
	if installedProxy && !ownerhttp.MatchesPeerURI(samplerCertificate.Leaf, installationProxyServerURI) {
		return nil, nil, nil, nil, errors.New("installation observation requires the installed proxy server identity")
	}
	return sample, reader, peers, identities, nil
}

func (cfg installationObservationListener) open(name string, budget time.Duration) (*http.Server, error) {
	server, err := ownerListener(cfg.Listen, name, budget)
	if err != nil {
		return nil, err
	}
	callers := slices.Clone(cfg.CallerURIs)
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.SessionTicketsDisabled = true
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			!slices.ContainsFunc(callers, func(uri string) bool { return ownerhttp.MatchesPeerURI(state.PeerCertificates[0], uri) }) {
			return errors.New("installation observation requires an installed client identity for this listener")
		}
		return nil
	}
	return server, nil
}
