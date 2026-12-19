// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package registrationrecovery

import "regexp"

var profilePattern = regexp.MustCompile(`^v1-[0-9a-f]{64}$`)

// ValidProfile identifies the versioned digest of an installed CLI profile.
func ValidProfile(digest string) bool { return profilePattern.MatchString(digest) }
