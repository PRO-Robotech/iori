// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const (
	vaultTokenFileEnv = "IORI_VAULT_TOKEN_FILE"
	vaultAudienceEnv  = "IORI_VAULT_AUDIENCE"
	vaultClientIDEnv  = "IORI_VAULT_CLIENT_ID"
)

type vaultProfile struct {
	PortalURL      string `json:"portalUrl"`
	Audience       string `json:"audience"`
	PortalClientID string `json:"portalClientId"`
}

func (p profile) vaultLoginProfile() (profile, error) {
	if p.Vault == nil {
		return profile{}, errors.New("Iori Vault browser login requires an operator-supplied Vault profile")
	}
	_, portal, err := profileOrigins(p.APIURL, p.PortalURL)
	if err != nil {
		return profile{}, err
	}
	vaultPortal, err := ioriclient.NormalizeOrigin(p.Vault.PortalURL)
	if err != nil || vaultPortal == portal {
		return profile{}, errors.New("Iori Vault portal requires a distinct HTTPS origin")
	}
	if p.PortalClientID == "" || p.Vault.PortalClientID == "" || p.Vault.PortalClientID == p.PortalClientID {
		return profile{}, errors.New("Iori Vault portal requires a distinct Kaname OAuth client ID")
	}
	if p.Vault.Audience == "" || p.Vault.Audience == p.Audience {
		return profile{}, errors.New("Iori Vault portal requires a distinct Kaname audience")
	}
	p.PortalURL = vaultPortal
	p.PortalClientID = p.Vault.PortalClientID
	p.Audience = p.Vault.Audience
	p.ServiceAccountClients = nil
	p.Vault = nil
	return p, nil
}

func vaultCredentialPath(name string) (string, error) {
	stateDir, err := ioriStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(stateDir, "credentials", "vault", name+".token"), nil
}

func vaultFileMode() bool {
	for _, variable := range []string{vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		if _, configured := os.LookupEnv(variable); configured {
			return true
		}
	}
	return false
}

func (p profile) vaultCredentialProvider(name string, primaryFileMode bool) (ioriclient.CredentialProvider, error) {
	if vaultFileMode() {
		return p.vaultFileProvider()
	}
	if primaryFileMode || p.Vault == nil {
		return nil, nil
	}
	vault, err := p.vaultLoginProfile()
	if err != nil {
		return nil, err
	}
	path, err := vaultCredentialPath(name)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	verifier, err := vault.verifier()
	if err != nil {
		return nil, errors.New("Iori Vault credential verification profile is invalid")
	}
	return vaultAudienceProvider(storedCredentialProvider(verifier, vault, path, false), vault.Audience), nil
}

func (p profile) vaultFileProvider() (ioriclient.CredentialProvider, error) {
	read, err := p.verifiedVaultFileProvider()
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (ioriclient.Credential, error) {
		verified, err := read(ctx)
		return verified.Credential, err
	}, nil
}

func (p profile) verifiedVaultFileProvider() (func(context.Context) (ioricred.Verified, error), error) {
	tokenFile := os.Getenv(vaultTokenFileEnv)
	audience := os.Getenv(vaultAudienceEnv)
	clientID, clientSet := os.LookupEnv(vaultClientIDEnv)
	if tokenFile == "" || audience == "" {
		return nil, errors.New("set both IORI_VAULT_TOKEN_FILE and IORI_VAULT_AUDIENCE for protected Vault requests")
	}
	if audience == p.Audience {
		return nil, errors.New("IORI_VAULT_AUDIENCE must differ from the Iori profile audience")
	}
	p.Audience = audience
	if clientSet {
		if clientID == "" {
			return nil, errors.New("IORI_VAULT_CLIENT_ID requires a registered human OAuth client ID")
		}
		p.PortalClientID = clientID
	}
	verifier, err := p.verifier()
	if err != nil {
		return nil, errors.New("Iori Vault credential verification profile is invalid")
	}
	read := verifier.VerifiedFileProvider(tokenFile)
	return func(ctx context.Context) (ioricred.Verified, error) {
		verified, err := read(ctx)
		if err != nil {
			return ioricred.Verified{}, err
		}
		if !directKanameAudience(verified.Credential.Bearer, audience) {
			return ioricred.Verified{}, ioricred.ErrCredential
		}
		return verified, nil
	}, nil
}

func vaultAudienceProvider(source ioriclient.CredentialProvider, audience string) ioriclient.CredentialProvider {
	return func(ctx context.Context) (ioriclient.Credential, error) {
		credential, err := source(ctx)
		if err != nil {
			return ioriclient.Credential{}, err
		}
		if !directKanameAudience(credential.Bearer, audience) {
			return ioriclient.Credential{}, ioricred.ErrCredential
		}
		return credential, nil
	}
}

// directKanameAudience narrows an already verified Kaname token to one audience.
func directKanameAudience(verifiedJWT, audience string) bool {
	segments := strings.SplitN(verifiedJWT, ".", 4)
	if len(segments) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(segments[1])
	defer clear(raw)
	var claims map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &claims) != nil || claims["act"] != nil {
		return false
	}
	var identifier string
	if json.Unmarshal(claims["aud"], &identifier) == nil && identifier == audience {
		return true
	}
	var audiences []string
	return json.Unmarshal(claims["aud"], &audiences) == nil && len(audiences) == 1 && audiences[0] == audience
}
