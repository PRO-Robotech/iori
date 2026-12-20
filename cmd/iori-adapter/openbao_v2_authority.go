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
		authority, err := apiconfig.OpenAssignmentDatabaseOpenBaoV2Authority(ctx, path, purpose)
		if err != nil {
			return err
		}
		group.Go(func() error {
			defer cancel()
			defer authority.Close()
			return apiserver.ServeOwner(ctx, authority.Server, "OpenBao V2 authority")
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
		authority, err := apiconfig.OpenAssignmentDatabaseOpenBaoV2Authority(ctx, path, kindidentity.DatabaseCurrentBindingAudit)
		if err == nil {
			defer authority.Close()
			group, run := errgroup.WithContext(ctx)
			group.Go(func() error { return authority.Reconcile(run) })
			group.Go(func() error { return apiserver.ServeOwner(run, authority.Server, "OpenBao V2 authority") })
			return group.Wait()
		}
		timer.Reset(2 * time.Second)
	}
}
