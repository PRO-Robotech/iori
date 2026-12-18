// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package managedroute defines the public address contract shared by the
// installation controller and the user console. It holds no cluster credentials.
package managedroute

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Name derives a stable Service name from validated scope identifiers. Each
// identifier excludes NUL. Revisions and mutable display names are not inputs.
func Name(installation, cluster, account, project, application, environment, component string) string {
	parts := []string{"iori-managed-https-v1", installation, cluster, account, project, application, environment, component}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "iori-web-" + hex.EncodeToString(digest[:16])
}

// ValidProbePath accepts only a bounded origin-form HTTP path.
func ValidProbePath(path string) bool {
	if len(path) > 512 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "?#\\%") {
		return false
	}
	for i := range len(path) {
		if path[i] <= ' ' || path[i] > '~' {
			return false
		}
	}
	for segment := range strings.SplitSeq(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}
