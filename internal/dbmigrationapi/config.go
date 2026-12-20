// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbmigrationapi

import (
	"context"
	"crypto/ed25519"
	"sync"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

// Config carries the installed authorities for a human database migration
// decision. The installed Job target and the selected database are separate.
type Config struct {
	InstallationID, ClusterID, Audience, OwnerID string
	Installation                                 service.VaultWorkloadInstallation
	SigningKey                                   ed25519.PrivateKey
	ReadDatabase                                 dborderbridge.ReadNativeMigrationDatabase
	PutApproval                                  func(context.Context, workloadplans.JobMigrationApprovalTarget, workloadplans.JobMigrationApprovalEvidence) (workloadplans.JobMigrationApprovalEvidence, error)
	StateReader                                  func(func(context.Context, jobledger.Key) (dbordereffect.CNPGMigrationJob, error), dborderbridge.ReadNativeMigrationDatabaseOrder) (dbordereffect.ReadCNPGMigrationState, error)

	closeClients func()
}

// NewConfig binds the protected clients to the API process lifetime.
func NewConfig(config Config, closeClients func()) *Config {
	if closeClients != nil {
		config.closeClients = sync.OnceFunc(closeClients)
	}
	return &config
}

func (c *Config) Close() {
	if c != nil && c.closeClients != nil {
		c.closeClients()
	}
}
