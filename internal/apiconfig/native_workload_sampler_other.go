//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import "github.com/PRO-Robotech/iori/internal/controlpull"

func openNativeRouteObservationController(string) (controlpull.Handler, func(), error) {
	return nil, nil, controlpull.ErrUnsupported
}
