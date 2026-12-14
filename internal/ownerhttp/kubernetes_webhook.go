// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ownerhttp

import (
	"net/url"
	"strings"
	"time"
)

// MatchesKubernetesWebhookURL recognizes the literal webhook path and the
// optional canonical timeout sent by kube-apiserver for its request deadline.
func MatchesKubernetesWebhookURL(target *url.URL, path string) bool {
	if target == nil || target.EscapedPath() != path || target.Opaque != "" || target.ForceQuery {
		return false
	}
	if target.RawQuery == "" {
		return true
	}
	value, ok := strings.CutPrefix(target.RawQuery, "timeout=")
	if !ok {
		return false
	}
	timeout, err := time.ParseDuration(value)
	return err == nil && timeout >= time.Second && timeout <= 30*time.Second &&
		timeout%time.Second == 0 && timeout.String() == value
}
