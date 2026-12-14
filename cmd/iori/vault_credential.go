// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

func (p profile) vaultCredentialProvider() (ioriclient.CredentialProvider, error) {
	tokenFile, fileSet := os.LookupEnv("IORI_VAULT_TOKEN_FILE")
	audience, audienceSet := os.LookupEnv("IORI_VAULT_AUDIENCE")
	clientID, clientSet := os.LookupEnv("IORI_VAULT_CLIENT_ID")
	if !fileSet && !audienceSet && !clientSet {
		return nil, nil
	}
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
	source := verifier.FileProvider(tokenFile)
	return func(ctx context.Context) (ioriclient.Credential, error) {
		credential, err := source(ctx)
		if err != nil {
			return ioriclient.Credential{}, err
		}
		if !directVaultAudience(credential.Bearer, audience) {
			return ioriclient.Credential{}, ioricred.ErrCredential
		}
		return credential, nil
	}, nil
}

// directVaultAudience narrows an already verified Kaname token to one audience.
func directVaultAudience(verifiedJWT, audience string) bool {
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
