// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

// The API receives only the public binding. Only the Gateway can exchange
// authorization codes for this client and open its sealed session records.
type GatewayBrowserConfig struct {
	Origin       string `json:"origin"`
	ClientIDFile string `json:"clientIdFile"`
}

func (c Config) loadBrowserProfile(public access.KanameConfig) (*cliportal.BrowserProfile, error) {
	if c.CLILogin == nil || c.CLILogin.GatewayBrowser == nil {
		return nil, errors.New("missing Gateway browser configuration")
	}
	id, err := readEnrolledCLIClientID(c.CLILogin.GatewayBrowser.ClientIDFile)
	if err != nil {
		return nil, err
	}
	return c.bindBrowserProfile(public, id)
}

func (c Config) bindBrowserProfile(public access.KanameConfig, id string) (*cliportal.BrowserProfile, error) {
	login := c.CLILogin
	if login == nil || login.GatewayBrowser == nil || login.ConsoleEnabled || login.Postgres == nil ||
		!c.protectedMetricsKaname() || public.ReadTLS == nil || public.Audience != login.Primary.Origin ||
		login.GatewayBrowser.Origin != cliportal.KindBrowserOrigin || public.Audience != cliportal.KindBrowserAudience || public.Issuer != gatewayEnrollmentIssuer {
		return nil, errors.New("Gateway browser requires protected metrics, durable login and exclusive console ownership")
	}
	browser := login.GatewayBrowser
	_, service := public.ServiceAccountClients[id]
	if !kanameauthority.ValidInteractiveOAuthClientID(id) || id == public.PortalClientID || service {
		return nil, errors.New("missing or overlapping browser OAuth enrollment")
	}
	for _, other := range []*CLILoginProfile{login.Registration, login.Vault} {
		if other != nil && !cliportal.DistinctBrowserHost(browser.Origin, other.Origin) {
			return nil, errors.New("browser hostname overlaps a CLI sign-in profile")
		}
	}
	return cliportal.NewBrowserProfile(browser.Origin, cliportal.PostgresSessionBinding{
		InstallationID: c.InstallationID, Issuer: public.Issuer, Audience: public.Audience, ClientID: id,
	})
}
