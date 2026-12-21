// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func (c Config) loadNativeJobOutcome(ctx context.Context) (*effectreadback.NativeJobOutcomeConfig, error) {
	cfg := c.Platform.Evidence.NativeJobOutcome
	placement := c.Platform.Placement.InitialWorkload
	if c.InstallationID != kindDeliveryInstallation || cfg == nil || placement == nil || placement.JobTargetID != "native-jobs" ||
		!validMaterialPath(cfg.DSNFile) || !validMaterialPath(cfg.CAFile) || cfg.DSNFile == c.Database.DSNFile {
		return nil, errors.New("native Job evidence requires the dedicated installed placement and read-only database login")
	}
	database, err := cfg.Load()
	if err != nil {
		return nil, err
	}
	if !store.InstalledDatabaseLogin(database, store.ContractJobOutcome.Login()) {
		return nil, errors.New("native Job evidence requires its hostname-verified PostgreSQL mTLS endpoint")
	}
	wal, err := c.LoadWAL()
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	reader, err := jobledger.OpenNativeOutcomePostgres(startup, database, wal)
	if err != nil {
		return nil, err
	}
	return &effectreadback.NativeJobOutcomeConfig{ControllerID: placement.ControllerID, Reader: reader}, nil
}
