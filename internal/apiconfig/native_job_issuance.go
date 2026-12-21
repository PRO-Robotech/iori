// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

// NativeJobIssuanceConfig is used with a dedicated DSN for each protected
// operation. Receipt publication and terminal observation use separate roles.
type NativeJobIssuanceConfig struct {
	Database Database  `json:"database"`
	WAL      WALConfig `json:"wal"`
	Timeout  Duration  `json:"timeout"`
}

func OpenNativeJobIssuance(ctx context.Context, cfg NativeJobIssuanceConfig) (*jobissuance.NativePostgres, error) {
	database, wal, err := cfg.load(ctx, store.ContractJobReceiptWrite.Login())
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, cfg.Timeout.Value())
	defer cancel()
	return jobissuance.OpenNativePostgres(startup, database, wal)
}

func OpenNativeJobIssuanceReader(ctx context.Context, cfg NativeJobIssuanceConfig) (*jobissuance.NativeReceiptReader, error) {
	database, wal, err := cfg.load(ctx, store.ContractJobReceiptRead.Login())
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, cfg.Timeout.Value())
	defer cancel()
	return jobissuance.OpenNativeReceiptReader(startup, database, wal)
}

func (cfg NativeJobIssuanceConfig) load(ctx context.Context, login string) (*pgxpool.Config, *walauthority.Client, error) {
	budget := cfg.Timeout.Value()
	if ctx == nil || ctx.Err() != nil || budget <= 0 || budget > 15*time.Second {
		return nil, nil, errors.New("native Job issuance requires an installed observation budget")
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, err
	}
	if !store.InstalledDatabaseLogin(database, login) {
		return nil, nil, errors.New("native Job issuance requires its single hostname-verified PostgreSQL mTLS endpoint")
	}
	wal, err := cfg.WAL.load("iori-mvp")
	if err != nil {
		return nil, nil, err
	}
	return database, wal, nil
}
