// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registrationrecovery

import (
	"strings"
	"testing"
)

func TestProfilePreservesExistingReservationDigests(t *testing.T) {
	profile := Profile{
		APIOrigin: "https://iori.invalid", PrimaryPortalOrigin: "https://console.invalid",
		PrimaryAudience: "iori-public", PrimaryClientID: "iori-cli",
		RegistrationAudience: "https://kaname.invalid", RegistrationPortalOrigin: "https://register.invalid",
		RegistrationClientID: "register-cli", ClusterID: "fixture-cluster", WorkloadTrustDigest: "sha256:" + strings.Repeat("0", 64),
	}
	if got := profile.Digest(); got != "v1-57dc287b950f417249b2662060e5b1b9a9bbe6007ba695c4e56c4a2f0c4c3d46" {
		t.Fatalf("Application reservation digest changed: %s", got)
	}
	profile.ClusterID, profile.WorkloadTrustDigest = "", ""
	if got := profile.Digest(); got != "v1-45512ee8a322825afebef4478f161e49c4a79fc30536dbaa53c8045a4c531a43" {
		t.Fatalf("Environment reservation digest changed: %s", got)
	}
}
