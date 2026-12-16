// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/maintenancehttp"
)

// MaintenanceConfig describes the separately authenticated administration listener.
type MaintenanceConfig struct {
	Listen              ControllerListener        `json:"listen"`
	Bindings            []maintenancehttp.Binding `json:"bindings"`
	OperatorTrustDomain string                    `json:"operatorTrustDomain,omitempty"`
	PodAccess           bool                      `json:"podAccess,omitempty"`
}

func (c MaintenanceConfig) load(primaryClientID string) (*apiruntime.MaintenanceConfig, error) {
	var contour *maintenancehttp.Contour
	var err error
	if c.OperatorTrustDomain != "" {
		if len(c.Bindings) != 0 {
			return nil, errors.New("maintenance HTTPS requires one operator identity profile")
		}
		contour, err = maintenancehttp.NewUserContour(c.OperatorTrustDomain, primaryClientID)
	} else {
		contour, err = maintenancehttp.NewContour(c.Bindings)
	}
	if err != nil {
		return nil, err
	}
	listener, err := ownerListener(c.Listen, "maintenance HTTPS", 3*time.Second)
	if err != nil {
		return nil, err
	}
	return &apiruntime.MaintenanceConfig{Listener: listener, Contour: contour}, nil
}
