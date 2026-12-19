//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
)

func (w *loadedAssignmentInstallationWorkload) openAssignmentDatabaseDirectory(_ context.Context, cfg assignmentControllerConfig,
	_ *databaseInstallationChecks, _ *http.Server,
) (*http.Server, error) {
	if cfg.DatabaseOrderDirectory == nil {
		return nil, nil
	}
	return nil, errors.New("assignment database order directory requires Linux")
}
