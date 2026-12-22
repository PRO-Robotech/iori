// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/PRO-Robotech/corelib/acrlevel"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/store"
)

// CLILoginConfig enables CLI sign-in on the existing public API listener.
// The primary origin is also the only origin serving Iori resource APIs.
type CLILoginConfig struct {
	Primary        CLILoginProfile       `json:"primary"`
	Vault          *CLILoginProfile      `json:"vault,omitempty"`
	Registration   *CLILoginProfile      `json:"registration,omitempty"`
	ConsoleEnabled bool                  `json:"consoleEnabled,omitempty"`
	GatewayBrowser *GatewayBrowserConfig `json:"gatewayBrowser,omitempty"`
	Postgres       *CLILoginPostgres     `json:"postgres,omitempty"`
}

type CLILoginPostgres struct {
	Keys KeyRing `json:"keys"`
}

type CLILoginProfile struct {
	Origin      string       `json:"origin"`
	AllowedACRs []string     `json:"allowedAcrs"`
	Kaname      PortalKaname `json:"kaname"`
}

func (c CLILoginConfig) open(runtime apiruntime.Config) (_ *cliportal.PublicLogin, _ func() error, err error) {
	return c.openWithSessions(runtime, nil)
}

type cliSessionFactory func(cliportal.SessionConfig, PortalKaname, string) (*cliportal.SessionStore, error)

type cliHandlerFactory func(string, *cliportal.SessionStore, cliportal.Backend) (*cliportal.Handler, error)

func (c CLILoginConfig) openWithSessions(runtime apiruntime.Config, create cliSessionFactory) (_ *cliportal.PublicLogin, _ func() error, err error) {
	if (c.Postgres == nil) != (create == nil) {
		return nil, nil, errors.New("durable CLI login requires the configured PostgreSQL session store")
	}
	if !exactHTTPSOrigin(c.Primary.Origin) || c.Primary.Kaname.Issuer != runtime.PublicKaname.Issuer ||
		c.Primary.Kaname.Audience != runtime.PublicKaname.Audience {
		return nil, nil, errors.New("primary CLI login requires an exact HTTPS origin and the public Kaname admission profile")
	}
	primaryClient, err := c.Primary.Kaname.loadOAuthClient()
	if err != nil {
		return nil, nil, fmt.Errorf("load primary CLI client: %w", err)
	}
	defer clear(primaryClient.secret)
	if primaryClient.id == "" || primaryClient.id != runtime.PublicKaname.PortalClientID {
		return nil, nil, errors.New("primary CLI client differs from the public Kaname admission")
	}
	var vaultClient portalOAuthClient
	if c.Vault != nil {
		vaultClient, err = c.loadVaultClient(runtime, primaryClient)
		if err != nil {
			return nil, nil, err
		}
		defer clear(vaultClient.secret)
	}
	var registrationClient portalOAuthClient
	if c.Registration != nil {
		registrationClient, err = c.loadRegistrationClient(primaryClient, vaultClient)
		if err != nil {
			return nil, nil, err
		}
		defer clear(registrationClient.secret)
	}
	if c.GatewayBrowser != nil {
		browser := runtime.Listeners.Browser
		if browser == nil || c.ConsoleEnabled || create == nil || runtime.Listeners.GatewayIdentity == nil ||
			browser.Binding.ClientID == primaryClient.id || browser.Binding.ClientID == vaultClient.id || browser.Binding.ClientID == registrationClient.id {
			return nil, nil, errors.New("Gateway browser requires an independent Kaname client, mutual TLS and durable storage")
		}
	}
	newPrimary := cliportal.NewLoginHandler
	if c.ConsoleEnabled {
		newPrimary = cliportal.NewEmbeddedHandler
	}
	// loadRuntime enables the public admission material reader for the
	// protected metrics runtime, which uses the single system CA.
	trust := portalTLSProfile{systemCA: runtime.PublicKaname.ReadTLS != nil}
	primary, closePrimary, err := c.Primary.open(c.Primary.Origin, primaryClient, trust, newPrimary, create)
	if err != nil {
		return nil, nil, fmt.Errorf("open primary CLI login: %w", err)
	}
	var vault *cliportal.Handler
	var closeVault func() error
	var registration *cliportal.Handler
	var closeRegistration func() error
	closeLogin := func() error {
		err := closePrimary()
		if closeVault != nil {
			err = errors.Join(err, closeVault())
		}
		if closeRegistration != nil {
			err = errors.Join(err, closeRegistration())
		}
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, closeLogin())
		}
	}()
	if c.Vault != nil {
		vault, closeVault, err = c.Vault.open(c.Primary.Origin, vaultClient, trust, cliportal.NewLoginHandler, create)
		if err != nil {
			return nil, nil, fmt.Errorf("open Vault CLI login: %w", err)
		}
	}
	if c.Registration != nil {
		registration, closeRegistration, err = c.Registration.open(c.Primary.Origin, registrationClient, trust, cliportal.NewLoginHandler, create)
		if err != nil {
			return nil, nil, fmt.Errorf("open Kaname registration CLI login: %w", err)
		}
	}
	login, err := cliportal.NewPublicLogin(primary, vault, registration)
	if err != nil {
		return nil, nil, err
	}
	return login, closeLogin, nil
}

func (c CLILoginConfig) loadRegistrationClient(primary, vault portalOAuthClient) (portalOAuthClient, error) {
	profile := c.Registration.Kaname
	issuer := c.Primary.Kaname.Issuer
	if !exactHTTPSOrigin(c.Registration.Origin) || c.Registration.Origin == c.Primary.Origin ||
		profile.Issuer != issuer || profile.Origin != issuer || profile.Audience != issuer ||
		profile.Audience == c.Primary.Kaname.Audience ||
		(c.Vault != nil && (c.Registration.Origin == c.Vault.Origin || profile.Audience == c.Vault.Kaname.Audience)) ||
		!slices.Contains(c.Registration.AllowedACRs, "2") {
		return portalOAuthClient{}, errors.New("registration CLI login requires a separate HTTPS origin, the native Kaname audience and ACR 2")
	}
	for _, level := range c.Registration.AllowedACRs {
		if !acrlevel.Satisfies(level, "2") {
			return portalOAuthClient{}, errors.New("registration CLI login requires ACR 2 or higher")
		}
	}
	client, err := profile.loadOAuthClient()
	if err != nil {
		return portalOAuthClient{}, fmt.Errorf("load Kaname registration CLI client: %w", err)
	}
	if client.id == "" || client.id == primary.id || client.id == vault.id ||
		bytes.Equal(client.secret, primary.secret) || bytes.Equal(client.secret, vault.secret) {
		clear(client.secret)
		return portalOAuthClient{}, errors.New("registration CLI login requires a dedicated confidential OAuth client")
	}
	return client, nil
}

func (c CLILoginConfig) loadVaultClient(runtime apiruntime.Config, primary portalOAuthClient) (portalOAuthClient, error) {
	protected := runtime.Vault.Protected
	profile := c.Vault.Kaname
	if protected == nil || !exactHTTPSOrigin(c.Vault.Origin) || c.Vault.Origin == c.Primary.Origin ||
		profile.Issuer != c.Primary.Kaname.Issuer || profile.Issuer != protected.Admission.Issuer ||
		profile.Audience == c.Primary.Kaname.Audience || profile.Audience != protected.Admission.Audience ||
		profile.ClientSecretFile == c.Primary.Kaname.ClientSecretFile {
		return portalOAuthClient{}, errors.New("Vault CLI login requires a separate HTTPS origin, Vault admission and confidential client secret")
	}
	client, err := profile.loadOAuthClient()
	if err != nil {
		return portalOAuthClient{}, fmt.Errorf("load Vault CLI client: %w", err)
	}
	if client.id == "" || client.id == primary.id || client.id != protected.Admission.PortalClientID ||
		protected.ClientBindings[primary.id] != client.id || bytes.Equal(client.secret, primary.secret) {
		clear(client.secret)
		return portalOAuthClient{}, errors.New("Vault CLI client differs from the protected Kaname binding or reuses the primary client")
	}
	return client, nil
}

func (p CLILoginProfile) open(apiOrigin string, client portalOAuthClient, trust portalTLSProfile, newHandler cliHandlerFactory, create cliSessionFactory) (*cliportal.Handler, func() error, error) {
	config := cliportal.SessionConfig{
		PortalOrigin: p.Origin, APIOrigins: []string{apiOrigin}, AllowedACRs: p.AllowedACRs,
	}
	var sessions *cliportal.SessionStore
	var err error
	if create == nil {
		sessions, err = cliportal.NewSessionStore(config)
	} else {
		sessions, err = create(config, p.Kaname, client.id)
	}
	if err != nil {
		return nil, nil, err
	}
	backend, err := p.Kaname.openClient(p.Origin+cliportal.KanameOAuthCallbackPath, client, trust)
	if err != nil {
		return nil, nil, err
	}
	handler, err := newHandler(p.Origin, sessions, backend)
	if err != nil {
		return nil, nil, errors.Join(err, backend.Close())
	}
	return handler, func() error {
		handler.CloseIdleConnections()
		return backend.Close()
	}, nil
}

func (c Config) openDurableCLILogin(ctx context.Context, runtime apiruntime.Config, pool *pgxpool.Pool, wal store.WALAuthority) (*cliportal.PublicLogin, func() error, error) {
	if c.CLILogin == nil || c.CLILogin.Postgres == nil || wal == nil {
		return nil, nil, errors.New("durable CLI login requires its PostgreSQL profile and WAL authority")
	}
	if pool == nil || ctx == nil || ctx.Err() != nil {
		return nil, nil, errors.New("durable CLI login requires the API database pool")
	}
	conn := pool.Config().ConnConfig
	if conn.User != "iori_api" || conn.Database != "iori" {
		return nil, nil, errors.New("durable CLI login requires the installed API database identity")
	}
	ring := c.CLILogin.Postgres.Keys
	keys, err := ring.Load()
	if err != nil {
		return nil, nil, fmt.Errorf("load durable CLI session keys: %w", err)
	}
	defer func() {
		for _, key := range keys {
			clear(key)
		}
	}()
	if err := c.checkDedicatedCLILoginKeys(keys); err != nil {
		return nil, nil, err
	}
	return c.CLILogin.openWithSessions(runtime, func(config cliportal.SessionConfig, kaname PortalKaname, clientID string) (*cliportal.SessionStore, error) {
		return cliportal.NewPostgresSessionStore(pool, wal, config, cliportal.PostgresSessionBinding{
			InstallationID: c.InstallationID, Issuer: kaname.Issuer, Audience: kaname.Audience, ClientID: clientID,
		}, ring.Active, keys)
	})
}

func (c Config) checkDedicatedCLILoginKeys(keys map[string][]byte) error {
	cli := make(map[[sha256.Size]byte]struct{}, len(keys))
	for _, key := range keys {
		cli[sha256.Sum256(key)] = struct{}{}
	}
	var paths []string
	for _, ring := range []KeyRing{c.PreconditionKeys, c.CursorKeys, c.VaultDigestKeys} {
		for _, file := range ring.Files {
			paths = append(paths, file)
		}
	}
	if p := c.Platform.Vault.Protected; p != nil {
		paths = append(paths, p.BodyKeyFile)
	}
	for _, path := range paths {
		material, err := readMaterial(path, maxRingKeySize, true)
		if err != nil {
			clear(material)
			return errors.New("could not verify CLI session key separation")
		}
		digest := sha256.Sum256(material)
		clear(material)
		if _, reused := cli[digest]; reused {
			return errors.New("durable CLI session keys must be dedicated to the login store")
		}
	}
	return nil
}
