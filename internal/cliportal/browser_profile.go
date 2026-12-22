// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"errors"
	"net/url"
)

// The Kind controller, Gateway and API share this public enrollment profile.
const (
	BrowserOriginEnv       = "IORI_GATEWAY_BROWSER_ORIGIN"
	KindBrowserAudience    = "https://iori-api.prt-iori.svc.cluster.local"
	KindBrowserOrigin      = "https://iori-console.prt-iori.svc.cluster.local"
	KindBrowserClientName  = "iori-gateway-browser"
	KindBrowserReceiptName = "iori-gateway-browser-oauth-receipt"
)

// BrowserProfile is the public configuration shared by the Gateway and
// the API. Neither the OAuth secret nor the session key belongs here.
type BrowserProfile struct {
	Session SessionConfig
	Binding PostgresSessionBinding
}

func NewBrowserProfile(origin string, binding PostgresSessionBinding) (*BrowserProfile, error) {
	if !DistinctBrowserHost(origin, binding.Audience, binding.Issuer) {
		return nil, errors.New("browser requires a dedicated hostname and an exact Iori audience")
	}
	config := SessionConfig{PortalOrigin: origin, APIOrigins: []string{binding.Audience}, AllowedACRs: []string{"2", "3"}}
	if _, err := browserStorageScope(config, binding); err != nil {
		return nil, err
	}
	return &BrowserProfile{Session: config, Binding: binding}, nil
}

// Host-only cookies are shared across ports on the same hostname.
func DistinctBrowserHost(origin string, others ...string) bool {
	if !isCanonicalHTTPSOrigin(origin) {
		return false
	}
	browser, err := url.Parse(origin)
	if err != nil {
		return false
	}
	for _, other := range others {
		if !isCanonicalHTTPSOrigin(other) {
			return false
		}
		u, err := url.Parse(other)
		if err != nil || u.Hostname() == browser.Hostname() {
			return false
		}
	}
	return true
}
