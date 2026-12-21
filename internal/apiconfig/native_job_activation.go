// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NativeJobActivationConfig binds separate admission observation and SQL roles
// to the same installed Job profile.
type NativeJobActivationConfig struct {
	InstallationID string    `json:"installationId"`
	ClusterID      string    `json:"clusterId"`
	PodCreatorUID  string    `json:"podCreatorUid"`
	Database       Database  `json:"database"`
	WAL            WALConfig `json:"wal"`
	Timeout        Duration  `json:"timeout"`
}

// The EXECUTE-only SQL owner only receives completed observations. It has
// no Kubernetes client, token or callback that can select a remote endpoint.
func (cfg NativeJobActivationConfig) open(ctx context.Context, observe jobledger.ObserveJobAdmission) (*jobledger.JobActivationPostgres, error) {
	budget := cfg.Timeout.Value()
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, err
	}
	if !store.InstalledDatabaseLogin(database, store.ContractJobActivation.Login()) {
		return nil, errors.New("native Job activation requires its single hostname-verified PostgreSQL mTLS endpoint")
	}
	wal, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return jobledger.OpenJobActivationPostgres(startup, database, wal, observe, budget)
}
