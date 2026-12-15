// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/maintenancehttp"
)

// MaintenanceConfig describes the separately authenticated administration listener.
type MaintenanceConfig struct {
	Listen    ControllerListener        `json:"listen"`
	Bindings  []maintenancehttp.Binding `json:"bindings"`
	PodAccess bool                      `json:"podAccess,omitempty"`
}

func (c MaintenanceConfig) load() (*apiruntime.MaintenanceConfig, error) {
	contour, err := maintenancehttp.NewContour(c.Bindings)
	if err != nil {
		return nil, err
	}
	listener, err := ownerListener(c.Listen, "maintenance HTTPS", 3*time.Second)
	if err != nil {
		return nil, err
	}
	return &apiruntime.MaintenanceConfig{Listener: listener, Contour: contour}, nil
}
