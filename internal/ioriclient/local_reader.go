// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import "net/http"

// NewLocalReader uses a local dispatcher while preserving SDK request and
// response validation. The dispatcher enforces the portal read allowlist.
func NewLocalReader(origin string, credentials CredentialProvider, dispatcher http.RoundTripper) (*Client, error) {
	parsed, err := parseOrigin(origin)
	if err != nil || parsed.String() != origin || credentials == nil || dispatcher == nil {
		return nil, inputError("Iori local reader requires an exact HTTPS origin, credentials and a dispatcher")
	}
	return &Client{
		origin: parsed, credentials: credentials, timeout: defaultRequestTimeout,
		reads: dispatcher, writes: dispatcher,
	}, nil
}
