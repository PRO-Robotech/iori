// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

var profileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type profile struct {
	APIURL                string               `json:"apiUrl"`
	PortalURL             string               `json:"portalUrl"`
	CAFile                string               `json:"caFile,omitempty"`
	Issuer                string               `json:"issuer"`
	Audience              string               `json:"audience"`
	PortalClientID        string               `json:"portalClientId,omitempty"`
	ServiceAccountClients map[string]string    `json:"serviceAccountClients,omitempty"`
	Keys                  []ioricred.KeyConfig `json:"keys"`
	KanameJWKS            json.RawMessage      `json:"kanameJwks,omitempty"`
	Vault                 *vaultProfile        `json:"vault,omitempty"`
	Registration          *registrationProfile `json:"registration,omitempty"`
}

type profileSession struct {
	client             *ioriclient.Client
	actor              cliintent.Actor
	activeAccount      string
	nativeRegistration *nativeRegistrationDriver
}

type profileMode uint8

const (
	singleExchange profileMode = iota
	boundReads
	boundWithRegistration
)

func profileClient(ctx context.Context, name string, mode profileMode) (profileSession, int, error) {
	bindActor := mode == boundReads || mode == boundWithRegistration
	var session profileSession
	path, err := profilePath(name)
	if err != nil {
		return session, 2, err
	}
	configured, err := loadProfile(path)
	if err != nil {
		return session, 2, err
	}
	verification, err := configured.verifier()
	if err != nil {
		return session, 3, err
	}
	tokenPath, provided := os.LookupEnv("IORI_TOKEN_FILE")
	selected, scoped := ctx.Value(profileContextKey{}).(selectedContext)
	if scoped && (provided || vaultFileMode() || !selected.matchesProfile(name, configured)) {
		return session, 3, contextLoginError(name)
	}
	vaultProvider, err := configured.vaultCredentialProvider(name, provided)
	if err != nil {
		return session, 2, err
	}
	provider := verification.FileProvider(tokenPath)
	if !provided {
		tokenPath, err := credentialPath(name)
		if err != nil {
			return session, 3, err
		}
		provider = storedCredentialProvider(verification, configured, tokenPath, !scoped)
	}
	if bindActor {
		credential, err := provider(ctx)
		if ctx.Err() != nil {
			return session, ioriclient.ExitCode(ctx.Err()), ctx.Err()
		}
		if err != nil {
			if scoped {
				return session, 3, contextLoginError(name)
			}
			return session, 3, errors.New("Iori credential verification failed")
		}
		session.actor = credentialActor(credential)
		if scoped && session.actor != selected.Actor {
			return session, 3, contextLoginError(name)
		}
		session.activeAccount = credential.ActiveAccount
		provider = actorProvider(provider, session.actor)
	}
	if mode == boundWithRegistration {
		session.nativeRegistration, err = configured.newNativeRegistrationDriver(name, session.actor, verification, provided)
		if err != nil {
			return session, 2, err
		}
	}
	session.client, err = ioriclient.New(ioriclient.Config{
		Origin: configured.APIURL, CAFile: configured.CAFile, Credentials: provider, VaultCredentials: vaultProvider,
		// Only these sessions recheck the original subject and OAuth client
		// before every exchange, including a deferred quota retry.
		RetryRateLimitedReads: bindActor,
	})
	if err != nil {
		return session, ioriclient.ExitCode(err), err
	}
	return session, 0, nil
}

func profilePath(name string) (string, error) {
	if !profileName.MatchString(name) {
		return "", errors.New("invalid Iori profile name")
	}
	configDir, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(configDir) {
		return "", errors.New("Iori configuration directory is unavailable")
	}
	return filepath.Join(configDir, "iori", "profiles", name+".json"), nil
}

func loadProfile(path string) (profile, error) {
	var configured profile
	raw, err := ioricred.ReadProfile(path)
	if err != nil {
		return configured, fmt.Errorf("%w. To use the installed profile, see iori admin attach --help. For direct HTTPS access, see iori profile set --help", err)
	}
	data, err := jcs.Transform(raw)
	if err != nil {
		return configured, errors.New("invalid Iori profile JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&configured); err != nil {
		return profile{}, errors.New("invalid Iori profile JSON")
	}
	directory := filepath.Dir(path)
	configured.CAFile = profileFile(directory, configured.CAFile)
	for index := range configured.Keys {
		configured.Keys[index].PEMFile = profileFile(directory, configured.Keys[index].PEMFile)
	}
	if configured.Registration != nil && configured.Registration.WorkloadFederation != nil {
		federation := configured.Registration.WorkloadFederation
		federation.PublicKeyFile = profileFile(directory, federation.PublicKeyFile)
	}
	return configured, nil
}

func (p profile) verifier() (*ioricred.Verifier, error) {
	config := ioricred.Config{
		Issuer: p.Issuer, Audience: p.Audience, PortalClientID: p.PortalClientID,
		ServiceAccountClients: p.ServiceAccountClients, Keys: p.Keys,
	}
	var verification *ioricred.Verifier
	var err error
	if len(p.KanameJWKS) > 0 {
		verification, err = ioricred.NewKanameJWKSVerifier(config, p.KanameJWKS)
	} else {
		verification, err = ioricred.New(config)
	}
	if err != nil {
		return nil, errors.New("Iori credential verification profile is invalid")
	}
	return verification, nil
}

func credentialPath(name string) (string, error) {
	stateDir, err := ioriStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(stateDir, "credentials", name+".token"), nil
}

func credentialActor(credential ioriclient.Credential) cliintent.Actor {
	return cliintent.Actor{SubjectID: credential.SubjectID, ClientID: credential.ClientID}
}

type specMutationAccountKey struct{}

func actorProvider(provider ioriclient.CredentialProvider, actor cliintent.Actor) ioriclient.CredentialProvider {
	return func(ctx context.Context) (ioriclient.Credential, error) {
		credential, err := provider(ctx)
		if err != nil {
			return ioriclient.Credential{}, err
		}
		if credentialActor(credential) != actor {
			return ioriclient.Credential{}, cliintent.ErrIdentityMismatch
		}
		if account, pinned := ctx.Value(specMutationAccountKey{}).(string); pinned && account != credential.ActiveAccount {
			return ioriclient.Credential{}, cliintent.ErrIdentityMismatch
		}
		return credential, nil
	}
}

func profileFile(directory, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(directory, path)
}

func ioriStateDir() (string, error) {
	if state := os.Getenv("XDG_STATE_HOME"); state != "" && filepath.IsAbs(state) {
		return filepath.Join(state, "iori"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.New("Iori credential directory is unavailable")
	}
	return filepath.Join(home, ".local", "state", "iori"), nil
}
