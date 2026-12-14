// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
)

func openWorkloadRoute(ctx context.Context, path string) (*http.Server, func(), error) {
	return apiconfig.OpenVaultWorkloadRoute(ctx, path)
}

func openWorkloadDelivery(ctx context.Context, path string) (*http.Server, func(), error) {
	return apiconfig.OpenWorkloadDeliveryOwner(ctx, path)
}
