// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultkv

import "regexp"

var openBaoLoginSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// ValidOpenBaoJWTLogin checks the same literal mount and role used by the
// protected route and the metadata reader.
func ValidOpenBaoJWTLogin(authMount, role string) bool {
	return openBaoLoginSegment.MatchString(authMount) && openBaoLoginSegment.MatchString(role)
}
