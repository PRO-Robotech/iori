// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/workloadreadback"
)

type workloadReadbackConfiguration struct {
	Version            int                                 `json:"version"`
	InstallationID     string                              `json:"installationId"`
	Timeout            Duration                            `json:"timeout"`
	Reader             workloadReadbackListener            `json:"reader"`
	Publisher          workloadReadbackListener            `json:"publisher"`
	Scopes             []effectreadback.WorkloadOwnerScope `json:"scopes"`
	Database           Database                            `json:"database"`
	WAL                WALConfig                           `json:"wal"`
	ProfileAuthorities []workloadProfileAuthority          `json:"profileAuthorities,omitempty"`
}

type workloadReadbackListener struct {
	Listen    ControllerListener `json:"listen"`
	CallerURI string             `json:"callerUri"`
}

// OpenWorkloadReadback builds the separate effect-owner service. Its evidence
// store is provisioned by the operator before the listeners are opened.
func OpenWorkloadReadback(ctx context.Context, path string) (reader, publisher *http.Server, closeStore func(), err error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, nil, errors.New("could not read trusted workload readback configuration")
	}
	defer clear(raw)
	var cfg workloadReadbackConfiguration
	if err := decodeStrictJSON(raw, &cfg, "workload readback configuration"); err != nil {
		return nil, nil, nil, err
	}
	budget := cfg.Timeout.Value()
	if cfg.Version != 1 || budget <= 0 || budget > 3*time.Second || cfg.Reader.CallerURI == cfg.Publisher.CallerURI ||
		cfg.Reader.Listen.Address == cfg.Publisher.Listen.Address {
		return nil, nil, nil, errors.New("workload readback requires version 1, a timeout up to 3s and separate reader and publisher listeners and peers")
	}
	reader, err = ownerListener(cfg.Reader.Listen, "workload readback", budget)
	if err != nil {
		return nil, nil, nil, err
	}
	publisher, err = ownerListener(cfg.Publisher.Listen, "workload snapshot publisher", budget)
	if err != nil {
		return nil, nil, nil, err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, nil, err
	}
	authority, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		return nil, nil, nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snapshots, err := workloadreadback.OpenPostgresStore(startup, database, authority)
	if err != nil {
		return nil, nil, nil, err
	}
	profiles, closeProfiles, err := cfg.loadProfileAuthorities(budget)
	if err != nil {
		snapshots.Close()
		return nil, nil, nil, err
	}
	closeStore = func() {
		closeProfiles()
		snapshots.Close()
	}
	reader.Handler, err = effectreadback.NewWorkloadOwner(effectreadback.WorkloadOwnerConfig{
		InstallationID: cfg.InstallationID, CallerURI: cfg.Reader.CallerURI, Scopes: cfg.Scopes, Timeout: budget, Profiles: profiles,
	}, snapshots)
	if err != nil {
		closeStore()
		return nil, nil, nil, err
	}
	publisher.Handler, err = effectreadback.NewWorkloadSnapshotPublisher(effectreadback.WorkloadOwnerConfig{
		InstallationID: cfg.InstallationID, CallerURI: cfg.Publisher.CallerURI, Scopes: cfg.Scopes, Timeout: budget,
	}, snapshots)
	if err != nil {
		closeStore()
		return nil, nil, nil, err
	}
	return reader, publisher, closeStore, nil
}
