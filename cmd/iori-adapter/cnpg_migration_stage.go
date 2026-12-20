// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

// The OpenBao release starts before the Iori journal and public pins. A
// pending stage profile must not gate the platform readiness used by Iori.
func startBaoCNPGMigrationStage(ctx context.Context) (<-chan error, func()) {
	path := os.Getenv("IORI_CNPG_MIGRATION_STAGE_PROFILE")
	if path == "" {
		return nil, func() {}
	}
	work, cancel := context.WithCancel(ctx)
	status := make(chan error, 1)
	stopped := make(chan struct{})
	go func() {
		defer close(status)
		defer close(stopped)
		timer := time.NewTimer(0)
		defer timer.Stop()
		for {
			select {
			case <-work.Done():
				return
			case <-timer.C:
			}
			server, release, err := apiconfig.OpenAssignmentCNPGMigrationStage(work, path)
			if err != nil {
				timer.Reset(2 * time.Second)
				continue
			}
			err = apiserver.ServeOwner(work, server, "CNPG migration stage")
			release()
			if err != nil && work.Err() == nil {
				status <- err
			}
			return
		}
	}()
	return status, func() {
		cancel()
		<-stopped
	}
}
