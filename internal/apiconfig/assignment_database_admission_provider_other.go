//go:build !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
)

func (AssignmentDatabaseAdmissionProvider) load(dborderbridge.InstallationRegistry, dborderproof.Settings,
	[]string,
) (loadedAssignmentDatabaseAdmissionProvider, error) {
	return loadedAssignmentDatabaseAdmissionProvider{}, dborderowner.ErrInvalid
}
