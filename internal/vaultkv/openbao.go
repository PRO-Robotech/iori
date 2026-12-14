// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultkv

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	openBaoLoginSegment   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	openBaoRevisionDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidOpenBaoJWTLogin checks the same literal mount and role used by the
// protected route and the metadata reader.
func ValidOpenBaoJWTLogin(authMount, role string) bool {
	return openBaoLoginSegment.MatchString(authMount) && openBaoLoginSegment.MatchString(role)
}

// OpenBaoProfileDigest binds the approved revision to the native login used
// for that profile. A profile can serve several KV mounts at the same origin;
// the individual proofs still pin the exact mount and physical KV route.
func OpenBaoProfileDigest(endpoint Endpoint, authMount, role, revisionDigest string) string {
	if endpoint.AuthMode != AuthProtectedOAuth || endpoint.Validate() != nil ||
		!ValidOpenBaoJWTLogin(authMount, role) || !openBaoRevisionDigest.MatchString(revisionDigest) {
		return ""
	}
	input := strings.Join([]string{
		"iori-openbao-profile-v1", endpoint.Origin, endpoint.Namespace, authMount, role, revisionDigest,
	}, "\x00")
	digest := sha256.Sum256([]byte(input))
	return "sha256:" + hex.EncodeToString(digest[:])
}
