// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"strings"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

const applicationRepositoryPrefix = "iori/apps/"

// ApplicationRepository identifies the one repository shared by all
// environments of the application at a canonical native address.
func ApplicationRepository(address store.Address) (string, bool) {
	if !ids.IsValid(address.AccountID, "acc") || !ids.IsValid(address.ProjectID, "prj") ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		return "", false
	}
	return applicationRepositoryPrefix + address.AccountID + "/" + address.ProjectID + "/" + address.ApplicationID, true
}

// IsApplicationRepository reports whether a path is in the reserved native
// namespace, even when the path itself is malformed.
func IsApplicationRepository(repository string) bool {
	return strings.HasPrefix(repository, applicationRepositoryPrefix)
}
