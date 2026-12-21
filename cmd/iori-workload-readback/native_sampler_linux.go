// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
)

func serveNativeSampler(ctx context.Context, path string) error {
	server, release, err := apiconfig.OpenNativeWorkloadSamplerServer(path)
	if err != nil {
		return err
	}
	defer release()
	return apiserver.ServeOwner(ctx, server, "native workload sampler")
}
