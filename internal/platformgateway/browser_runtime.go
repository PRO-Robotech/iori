// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net/http"
	"os"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	browserAgentFile = "/vault/secrets/iori-gateway-browser.json"
)

// Browser credentials use a single owner-readable snapshot rendered by the
// Agent. The public client ID is also pinned outside that secret, on both peers.
type browserKeys struct {
	secret, active string
	versions       map[string][]byte
}

func (k browserKeys) clear() {
	for _, key := range k.versions {
		clear(key)
	}
}

func readBrowserSnapshot() ([]byte, error) {
	return trustedfile.Read(browserAgentFile, 8<<10, true)
}

func decodeBrowserKeys(raw []byte, clientID string) (browserKeys, error) {
	if len(raw) > 8<<10 {
		return browserKeys{}, gatewayMaterialError
	}
	data, err := nativecreate.DecodeObject(raw)
	if err != nil || len(data) != 4 || data["clientId"] != clientID {
		return browserKeys{}, gatewayMaterialError
	}
	secret, _ := data["clientSecret"].(string)
	active, _ := data["activeKey"].(string)
	versions, _ := data["sessionKeys"].(map[string]any)
	if !kanameauthority.ValidInteractiveClientSecret(secret) || active == "" || versions[active] == nil || len(versions) > 16 {
		return browserKeys{}, gatewayMaterialError
	}
	keys := browserKeys{secret: secret, active: active, versions: make(map[string][]byte, len(versions))}
	// Kaname encodes client secrets as base64url. Platform session keys use
	// padded standard base64 in OpenBao. Compare the decoded key material.
	seen := map[string]bool{secret: true}
	for id, value := range versions {
		encoded, _ := value.(string)
		key, err := base64.StdEncoding.Strict().DecodeString(encoded)
		canonical := base64.RawURLEncoding.EncodeToString(key)
		if err != nil || len(key) != 32 || len(encoded) != base64.StdEncoding.EncodedLen(32) || seen[canonical] {
			clear(key)
			keys.clear()
			return browserKeys{}, gatewayMaterialError
		}
		seen[canonical] = true
		keys.versions[id] = key
	}
	return keys, nil
}

func (m gatewayMaterial) browserTLS() (cliportal.KanameTLSMaterial, error) {
	admission, err := m.kanameAdmissionTLS()
	if err != nil {
		return cliportal.KanameTLSMaterial{}, err
	}
	// OAuth, JWKS and introspection select their own exact DNS names.
	admission.Primary.ServerName = ""
	return cliportal.KanameTLSMaterial{
		OAuth:             &tls.Config{RootCAs: admission.Primary.RootCAs, MinVersion: tls.VersionTLS12, VerifyConnection: verifyKanameServer},
		OAuthPeerDeadline: ownerhttp.SystemChainDeadline, Admission: admission,
	}, nil
}

func (m gatewayMaterial) publicHandler(g *Gateway, snapshot func() ([]byte, error)) (http.Handler, func(), error) {
	origin, enabled := os.LookupEnv(cliportal.BrowserOriginEnv)
	if !enabled {
		return g, func() {}, nil
	}
	if origin != cliportal.KindBrowserOrigin || g == nil || g.metrics == nil || snapshot == nil {
		return nil, nil, gatewayMaterialError
	}
	var clientID string
	err := withGatewayGeneration(m.directory, func(projection, generation *os.Root) error {
		var err error
		clientID, err = gatewayClientID(projection, generation, "browser.id")
		return err
	})
	if err != nil || clientID == m.primaryClient || clientID == m.registrationClient {
		return nil, nil, gatewayMaterialError
	}
	admission, _ := m.kanameConfigs()
	profile, err := cliportal.NewBrowserProfile(origin, cliportal.PostgresSessionBinding{
		InstallationID: g.metrics.Trust.InstallationID, Issuer: admission.Issuer, Audience: admission.Audience, ClientID: clientID,
	})
	if err != nil || admission.Audience != g.metrics.Trust.Origin {
		return nil, nil, gatewayMaterialError
	}
	raw, err := snapshot()
	defer clear(raw)
	if err != nil {
		return nil, nil, gatewayMaterialError
	}
	keys, err := decodeBrowserKeys(raw, clientID)
	if err != nil {
		return nil, nil, err
	}
	defer keys.clear()
	api := g.upstreams[Iori]
	sessions, err := cliportal.NewGatewaySessionStore(profile.Session, profile.Binding, keys.active, keys.versions, api.target.String(), api.transport)
	if err != nil {
		return nil, nil, err
	}
	admission.PortalClientID = clientID
	login, err := cliportal.NewBrowserKaname(cliportal.KanameConfig{
		Origin: admission.Issuer, RedirectURI: origin + cliportal.BrowserOAuthCallbackPath,
		ClientID: clientID, ClientSecret: keys.secret, UseIssuerJWKS: true,
		ReadTLS: m.browserTLS, Timeout: gatewayPolicyLimit,
		TokenProfile:  ioricred.Config{Issuer: admission.Issuer, Audience: admission.Audience, PortalClientID: clientID},
		LiveAdmission: admission,
	})
	if err != nil {
		return nil, nil, err
	}
	admission.ReadTLS = m.kanameAdmissionTLS
	authority, err := access.NewKaname(admission)
	if err != nil {
		_ = login.Close()
		return nil, nil, errors.New("could not configure browser authorization")
	}
	cleanup := func() { _ = login.Close(); _ = authority.Close() }
	handler, err := g.withBrowser(origin, clientID, sessions, login, authority)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	return handler, cleanup, nil
}
