// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/placementseal"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const maxPlacementPolicySize = 512 << 10

type placementOwnerConfiguration struct {
	Version        int                `json:"version"`
	InstallationID string             `json:"installationId"`
	Listen         ControllerListener `json:"listen"`
	Timeout        Duration           `json:"timeout"`
	PolicyFile     string             `json:"policyFile"`
	PolicySHA256   string             `json:"policySha256"`
	Database       Database           `json:"database"`
	WAL            WALConfig          `json:"wal"`
}

type placementOwnerPolicy struct {
	Version        int                                    `json:"version"`
	InstallationID string                                 `json:"installationId"`
	Profiles       []effectreadback.FixedPlacementProfile `json:"profiles"`
}

type FixedPlacementConfig struct {
	PolicyFile   string    `json:"policyFile"`
	PolicySHA256 string    `json:"policySha256"`
	ReaderURI    string    `json:"readerUri"`
	DatabaseName string    `json:"databaseName"`
	Database     Database  `json:"database"`
	WAL          WALConfig `json:"wal"`
}

type InitialWorkloadPlacementConfig struct {
	AccountID         string `json:"accountId"`
	ControllerID      string `json:"controllerId"`
	ControllerPeerURI string `json:"controllerPeerUri"`
	WorkloadTargetID  string `json:"workloadTargetId"`
	JobTargetID       string `json:"jobTargetId,omitempty"`
}

func (cfg InitialWorkloadPlacementConfig) load(ctx context.Context, profiles apigrpc.ControllerProfileReader,
	clients map[string]string) (*effectreadback.InitialWorkloadPlacement, error) {
	if profiles == nil || !ownerhttp.ValidPeerURI(cfg.ControllerPeerURI) {
		return nil, errors.New("initial workload placement requires an enrolled controller peer")
	}
	matches := func(profile apigrpc.ControllerProfile) bool {
		return profile.Valid() && profile.PeerURI == cfg.ControllerPeerURI &&
			profile.AccountID == cfg.AccountID && profile.SubjectID == "service_account:"+cfg.ControllerID &&
			clients[profile.ClientID] == cfg.ControllerID
	}
	profile, found, err := profiles.ReadControllerProfile(ctx, cfg.ControllerPeerURI)
	if err != nil || !found || !matches(profile) || ctx.Err() != nil {
		return nil, errors.New("initial workload placement controller does not match its enrolled peer and Account")
	}
	available := func(ctx context.Context) (bool, error) {
		current, found, err := profiles.ReadControllerProfile(ctx, cfg.ControllerPeerURI)
		if profile.InstallationProjects {
			return found && current == profile, err
		}
		return found && !current.InstallationProjects && matches(current), err
	}
	return &effectreadback.InitialWorkloadPlacement{
		AccountID: cfg.AccountID, ControllerID: cfg.ControllerID, TargetID: cfg.WorkloadTargetID, JobTargetID: cfg.JobTargetID,
		InstallationProjects: profile.InstallationProjects, ControllerAvailable: available,
	}, nil
}

// OpenPlacementOwner loads the operator's immutable topology before returning
// the private mTLS server. Neither endpoint writes a plan or an effect.
func OpenPlacementOwner(ctx context.Context, path string, kubernetes bool) (*http.Server, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, errors.New("could not read trusted placement owner configuration")
	}
	var cfg placementOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "placement owner configuration"); err != nil {
		return nil, err
	}
	if cfg.Version != 1 || !installationIDPattern.MatchString(cfg.InstallationID) ||
		cfg.Timeout.Value() <= 0 || cfg.Timeout.Value() > 3*time.Second {
		return nil, errors.New("invalid placement owner installation or timeout")
	}
	if kubernetes && !kubernetesPodPort(cfg.Listen.Address, "8443") {
		return nil, errors.New("Kubernetes placement owner must listen on all Pod addresses on port 8443")
	}
	profiles, err := loadPlacementProfiles(cfg.InstallationID, cfg.PolicyFile, cfg.PolicySHA256)
	if err != nil {
		return nil, err
	}
	server, err := ownerListener(cfg.Listen, "placement owner", cfg.Timeout.Value())
	if err != nil {
		return nil, err
	}
	database, wal, err := loadPlacementLedger(cfg.InstallationID, cfg.Database, cfg.WAL, profiles)
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	seals, err := placementseal.Open(startup, database, wal)
	if err != nil {
		return nil, err
	}
	defer seals.Close()
	server.Handler, err = effectreadback.NewPlacementOwner(startup, cfg.InstallationID, cfg.Timeout.Value(), profiles, seals)
	if err != nil {
		return nil, err
	}
	return server, nil
}

func (cfg FixedPlacementConfig) open(ctx context.Context, installation string, timeout time.Duration,
	catalogue []store.FenceTarget, initial *effectreadback.InitialWorkloadPlacement) (*effectreadback.PlacementClient, *effectreadback.AssignmentPlanner, error) {
	if timeout <= 0 || timeout > 3*time.Second || !ownerhttp.ValidPeerURI(cfg.ReaderURI) {
		return nil, nil, errors.New("fixed placement requires an operator reader URI and timeout up to 3s")
	}
	if cfg.DatabaseName == "" {
		return nil, nil, errors.New("fixed placement requires an approved database name")
	}
	profiles, err := loadPlacementProfiles(installation, cfg.PolicyFile, cfg.PolicySHA256)
	if err != nil {
		return nil, nil, err
	}
	database, wal, err := loadPlacementLedger(installation, cfg.Database, cfg.WAL, profiles)
	if err != nil {
		return nil, nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	seals, err := placementseal.OpenForDatabase(startup, database, wal, cfg.DatabaseName)
	if err != nil {
		return nil, nil, err
	}
	defer seals.Close()
	return effectreadback.NewLocalPlacement(startup, effectreadback.LocalPlacementConfig{
		InstallationID: installation, ReaderURI: cfg.ReaderURI, Timeout: timeout, Profiles: profiles, Catalogue: catalogue,
		InitialWorkload: initial,
	}, seals)
}

func loadPlacementProfiles(installation, path, expectedSHA256 string) ([]effectreadback.FixedPlacementProfile, error) {
	data, err := readMaterial(path, maxPlacementPolicySize, false)
	if err != nil {
		return nil, errors.New("could not read trusted placement policy")
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != expectedSHA256 {
		return nil, errors.New("placement policy SHA-256 differs from the installation pin")
	}
	var policy placementOwnerPolicy
	if err := decodeStrictJSON(data, &policy, "placement policy"); err != nil {
		return nil, err
	}
	if policy.Version != 1 || policy.InstallationID != installation {
		return nil, errors.New("placement policy does not match the installed authority")
	}
	return policy.Profiles, nil
}

func loadPlacementLedger(installation string, database Database, cfg WALConfig,
	profiles []effectreadback.FixedPlacementProfile) (*pgxpool.Config, *walauthority.Client, error) {
	var readers []string
	for _, profile := range profiles {
		readers = append(readers, profile.Readers...)
	}
	walPeer, err := loadWorkloadOwnerTransport(cfg.Owner, cfg.Timeout.Value(), readers...)
	if err != nil {
		return nil, nil, err
	}
	wal, err := walauthority.New(walauthority.Config{InstallationID: installation, Profile: cfg.Profile, Origin: walPeer.Origin,
		PeerURI: walPeer.PeerURI, ClientCertificate: walPeer.ClientCertificate, RootCAs: walPeer.RootCAs, Timeout: walPeer.Timeout})
	if err != nil {
		return nil, nil, err
	}
	pool, err := database.Load()
	if err != nil {
		return nil, nil, err
	}
	return pool, wal, nil
}
