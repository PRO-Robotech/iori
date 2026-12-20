// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/PRO-Robotech/corelib/acrlevel"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ioricred"
)

const registrationACR = "2"

type credentialAccountMismatch struct {
	session, active, expected string
}

func (e *credentialAccountMismatch) Error() string {
	return "the saved credential uses a different Kaname account"
}

func (e *credentialAccountMismatch) Unwrap() error { return ioricred.ErrCredential }

func describeCredentialAccountMismatch(session, active, expected string) string {
	if active == "" {
		return fmt.Sprintf("%s carries a noncanonical account claim. Expected account/%s.", session, expected)
	}
	return fmt.Sprintf("%s uses account/%s. Expected account/%s.", session, active, expected)
}

func checkCredentialAccount(ctx context.Context, active, session string) error {
	if registrationAccountMatches(ctx, active) {
		return nil
	}
	expected, _ := ctx.Value(registrationAccountKey{}).(string)
	return &credentialAccountMismatch{session: session, active: canonicalAccountClaim(active), expected: canonicalAccountClaim(expected)}
}

func boundPrimaryBrowserCredential(source func(context.Context) (ioricred.Verified, error), actor cliintent.Actor) ioriclient.CredentialProvider {
	return func(ctx context.Context) (ioriclient.Credential, error) {
		current, err := source(ctx)
		if err != nil {
			return ioriclient.Credential{}, err
		}
		if credentialActor(current.Credential) != actor || !strings.HasPrefix(current.Credential.SubjectID, "user:") {
			return ioriclient.Credential{}, cliintent.ErrIdentityMismatch
		}
		if err := checkCredentialAccount(ctx, current.ActiveAccount, "Iori"); err != nil {
			return ioriclient.Credential{}, err
		}
		return current.Credential, nil
	}
}

type registrationProfile struct {
	GrantAccounts      ioriclient.ProjectGrantAccounts `json:"projectGrantAccounts,omitzero"`
	PortalURL          string                          `json:"portalUrl"`
	PortalClientID     string                          `json:"portalClientId"`
	WorkloadFederation *workloadFederationProfile      `json:"workloadFederation,omitempty"`
}

func (p profile) registrationLoginProfile() (profile, error) {
	if p.Registration == nil {
		return profile{}, errors.New("Iori registration login requires an operator-supplied registration profile")
	}
	if a := p.Registration.GrantAccounts; a != (ioriclient.ProjectGrantAccounts{}) && !a.Valid() {
		return profile{}, errors.New("registration requires distinct Iori project reader and controller IDs")
	}
	api, primaryPortal, err := profileOrigins(p.APIURL, p.PortalURL)
	if err != nil {
		return profile{}, err
	}
	issuer, err := ioriclient.NormalizeOrigin(p.Issuer)
	if err != nil || issuer != p.Issuer || issuer == p.Audience || issuer == api {
		return profile{}, errors.New("Iori registration requires a canonical Kaname issuer with a distinct public audience")
	}
	portal, err := ioriclient.NormalizeOrigin(p.Registration.PortalURL)
	if err != nil || portal == api || portal == primaryPortal || portal == issuer {
		return profile{}, errors.New("Iori registration login requires a distinct HTTPS portal origin")
	}
	client := p.Registration.PortalClientID
	if p.PortalClientID == "" || client == "" || client == p.PortalClientID || p.ServiceAccountClients[client] != "" {
		return profile{}, errors.New("Iori registration login requires a distinct human OAuth client")
	}
	if p.Vault != nil {
		vaultPortal, err := ioriclient.NormalizeOrigin(p.Vault.PortalURL)
		if err != nil || portal == vaultPortal || client == p.Vault.PortalClientID || issuer == p.Vault.Audience {
			return profile{}, errors.New("Iori registration and Vault logins require distinct portals, audiences and clients")
		}
	}
	p.APIURL = api
	p.PortalURL = portal
	p.Audience = issuer
	p.PortalClientID = client
	p.ServiceAccountClients = nil
	p.Vault = nil
	p.Registration = nil
	return p, nil
}

func registrationCredentialPath(name string) (string, error) {
	stateDir, err := ioriStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(stateDir, "credentials", "registration", name+".token"), nil
}

func runRegistrationLogin(ctx context.Context, cmd command, primary profile, stdout, stderr io.Writer) int {
	if vaultFileMode() {
		fmt.Fprintln(stderr, "Iori registration browser login is unavailable in file credential mode")
		return 2
	}
	registration, err := primary.registrationLoginProfile()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	path, err := registrationCredentialPath(cmd.profile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return runBoundBrowserLogin(ctx, cmd, primary, registration, path, "registration", stdout, stderr)
}

func (p profile) newNativeRegistrationDriver(name string, actor cliintent.Actor, primary *ioricred.Verifier, primaryFileMode bool) (*nativeRegistrationDriver, error) {
	if p.Registration == nil {
		return nil, nil
	}
	if primaryFileMode || vaultFileMode() || !strings.HasPrefix(actor.SubjectID, "user:") {
		return &nativeRegistrationDriver{
			unavailable: fmt.Errorf("%w: Iori registration requires a browser login for this profile", cliintent.ErrIdentityMismatch),
		}, nil
	}
	registration, err := p.registrationLoginProfile()
	if err != nil {
		return nil, err
	}
	credentials, err := p.registrationCredentialProvider(name, actor, primary, registration)
	if err != nil {
		return nil, err
	}
	client, err := ioriclient.NewChildRegistrationClient(ioriclient.ChildRegistrationConfig{
		Origin: registration.Audience, CAFile: registration.CAFile, Credentials: credentials,
	})
	if err != nil {
		return nil, err
	}
	workloadIdentity, err := newWorkloadIdentityRegistration(p, client)
	return &nativeRegistrationDriver{
		pin:                     cliintent.NativeRegistrationPin{Origin: registration.Audience, ClientID: registration.PortalClientID},
		registerChild:           client.RegisterChild,
		workloadIdentity:        workloadIdentity,
		workloadIdentityErr:     err,
		registrationCredentials: credentials,
		withdrawEnvironment:     client.WithdrawIoriEnvironment,
		recoveryProfile:         newRegistrationRecoveryProfile(p, registration),
		verifyWorkloadIdentity:  client.VerifyActiveWorkloadIdentity,
	}, nil
}

func (p profile) registrationCredentialProvider(name string, actor cliintent.Actor, primary *ioricred.Verifier, registration profile) (ioriclient.CredentialProvider, error) {
	primaryPath, err := credentialPath(name)
	if err != nil {
		return nil, err
	}
	nativePath, err := registrationCredentialPath(name)
	if err != nil {
		return nil, err
	}
	verifier, err := registration.verifier()
	if err != nil {
		return nil, err
	}
	primarySource := boundPrimaryBrowserCredential(verifiedStoredCredentialProvider(primary, p, primaryPath, false), actor)
	nativeSource := verifiedStoredCredentialProvider(verifier, registration, nativePath, false)
	return func(ctx context.Context) (ioriclient.Credential, error) {
		if _, err := primarySource(ctx); err != nil {
			return ioriclient.Credential{}, err
		}
		verified, err := nativeSource(ctx)
		if err != nil {
			return ioriclient.Credential{}, err
		}
		native := verified.Credential
		if native.SubjectID != actor.SubjectID || !acrlevel.Satisfies(verified.ACR, registrationACR) ||
			!directKanameAudience(native.Bearer, registration.Audience) {
			return ioriclient.Credential{}, ioricred.ErrCredential
		}
		if err := checkCredentialAccount(ctx, verified.ActiveAccount, "Registration"); err != nil {
			return ioriclient.Credential{}, err
		}
		return native, nil
	}, nil
}
