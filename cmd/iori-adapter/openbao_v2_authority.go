// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func runWithOpenBaoV2Authority(ctx context.Context, purpose kindidentity.DatabaseCurrentBindingPurpose, run func(context.Context) error) error {
	path := os.Getenv("IORI_OPENBAO_V2_AUTHORITY_PROFILE")
	if path == "" {
		return run(ctx)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var group errgroup.Group
	if purpose == kindidentity.DatabaseCurrentBindingAudit {
		// The OpenBao release starts before Iori publishes the platform's
		// database runtime profile. Existing foundation reconciliation remains live.
		group.Go(func() error {
			defer cancel()
			return serveOpenBaoV2PlatformAuthority(ctx, path)
		})
	} else {
		server, release, err := apiconfig.OpenAssignmentDatabaseOpenBaoV2Authority(ctx, path, purpose)
		if err != nil {
			return err
		}
		group.Go(func() error {
			defer cancel()
			defer release()
			return apiserver.ServeOwner(ctx, server, "OpenBao V2 authority")
		})
	}
	group.Go(func() error {
		defer cancel()
		return run(ctx)
	})
	return group.Wait()
}

func serveOpenBaoV2PlatformAuthority(ctx context.Context, path string) error {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		server, release, err := apiconfig.OpenAssignmentDatabaseOpenBaoV2Authority(ctx, path, kindidentity.DatabaseCurrentBindingAudit)
		if err == nil {
			defer release()
			return apiserver.ServeOwner(ctx, server, "OpenBao V2 authority")
		}
		timer.Reset(2 * time.Second)
	}
}
