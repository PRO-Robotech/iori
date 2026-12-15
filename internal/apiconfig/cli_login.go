// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/cliportal"
)

// CLILoginConfig enables CLI sign-in on the existing public API listener.
// The primary origin is also the only origin serving Iori resource APIs.
type CLILoginConfig struct {
	Primary           CLILoginProfile  `json:"primary"`
	Vault             *CLILoginProfile `json:"vault,omitempty"`
	RevisionAPICAFile string           `json:"revisionApiCaFile,omitempty"`
}

type CLILoginProfile struct {
	Origin      string       `json:"origin"`
	AllowedACRs []string     `json:"allowedAcrs"`
	Kaname      PortalKaname `json:"kaname"`
}

func (c CLILoginConfig) open(runtime apiruntime.Config) (_ *cliportal.PublicLogin, _ func() error, err error) {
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
	var revisionRoots *x509.CertPool
	if c.RevisionAPICAFile != "" {
		revisionRoots, err = LoadRoots(c.RevisionAPICAFile)
		if err != nil {
			return nil, nil, errors.New("could not load trusted Iori API CA for revision links")
		}
	}
	primary, closePrimary, err := c.Primary.open(c.Primary.Origin, primaryClient, revisionRoots != nil, revisionRoots)
	if err != nil {
		return nil, nil, fmt.Errorf("open primary CLI login: %w", err)
	}
	var vault *cliportal.Handler
	var closeVault func() error
	closeLogin := func() error {
		err := closePrimary()
		if closeVault != nil {
			err = errors.Join(err, closeVault())
		}
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, closeLogin())
		}
	}()
	if c.Vault != nil {
		vault, closeVault, err = c.Vault.open(c.Primary.Origin, vaultClient, false, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("open Vault CLI login: %w", err)
		}
	}
	login, err := cliportal.NewPublicLogin(primary, vault)
	if err != nil {
		return nil, nil, err
	}
	return login, closeLogin, nil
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

func (p CLILoginProfile) open(apiOrigin string, client portalOAuthClient, revisions bool, revisionRoots *x509.CertPool) (*cliportal.Handler, func() error, error) {
	store, err := cliportal.NewSessionStore(cliportal.SessionConfig{
		PortalOrigin: p.Origin, APIOrigins: []string{apiOrigin}, AllowedACRs: p.AllowedACRs,
	})
	if err != nil {
		return nil, nil, err
	}
	backend, err := p.Kaname.openClient(p.Origin+cliportal.KanameOAuthCallbackPath, client)
	if err != nil {
		return nil, nil, err
	}
	var handler *cliportal.Handler
	if revisions {
		handler, err = cliportal.NewHandler(p.Origin, store, backend, apiOrigin, revisionRoots)
	} else {
		handler, err = cliportal.NewLoginHandler(p.Origin, store, backend)
	}
	if err != nil {
		return nil, nil, errors.Join(err, backend.Close())
	}
	return handler, func() error {
		handler.CloseIdleConnections()
		return backend.Close()
	}, nil
}
