//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/controlpull"
)

func runNativeRouteObservationController(context.Context, string) error {
	return controlpull.ErrUnsupported
}
