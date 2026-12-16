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
	if !ids.IsValid(address.ProjectID, "prj") || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		return "", false
	}
	return WorkloadApplicationRepository(address.AccountID, address.ApplicationID)
}

// WorkloadApplicationRepository derives the repository from the account
// namespace and application ServiceAccount of a Kubernetes workload.
func WorkloadApplicationRepository(accountID, applicationID string) (string, bool) {
	if !ids.IsValid(accountID, "acc") || !jwsv1.ValidApplicationID(applicationID) {
		return "", false
	}
	return applicationRepositoryPrefix + accountID + "--" + applicationID, true
}

// IsApplicationRepository reports whether a path is in the reserved native
// namespace, even when the path itself is malformed.
func IsApplicationRepository(repository string) bool {
	return strings.HasPrefix(repository, applicationRepositoryPrefix)
}

// IsCanonicalApplicationRepository accepts only complete native repository
// names. It does not grant access or determine which application owns a Pod.
func IsCanonicalApplicationRepository(repository string) bool {
	suffix, ok := strings.CutPrefix(repository, applicationRepositoryPrefix)
	if !ok {
		return false
	}
	account, app, ok := strings.Cut(suffix, "--")
	if !ok {
		return false
	}
	want, valid := WorkloadApplicationRepository(account, app)
	return valid && want == repository
}
