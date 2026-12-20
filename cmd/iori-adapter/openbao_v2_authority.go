// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"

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
	server, release, err := apiconfig.OpenAssignmentDatabaseOpenBaoV2Authority(ctx, path, purpose)
	if err != nil {
		return err
	}
	defer release()
	var group errgroup.Group
	group.Go(func() error {
		defer cancel()
		return apiserver.ServeOwner(ctx, server, "OpenBao V2 authority")
	})
	group.Go(func() error {
		defer cancel()
		return run(ctx)
	})
	return group.Wait()
}
