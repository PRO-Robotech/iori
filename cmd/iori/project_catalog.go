// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

var (
	errProjectCatalogFileMode     = errors.New("the project catalog requires browser credentials")
	errProjectCatalogPrimaryLogin = errors.New("project commands require the current Iori browser login")
)

type projectCatalog struct {
	projects           []ioriclient.KanameProject
	kaname             *ioriclient.ChildRegistrationClient
	primary            profile
	actor              cliintent.Actor
	primaryCredentials ioriclient.CredentialProvider
	userID             string
	registrationOrigin string
}

func listIoriProjects(ctx context.Context, profileName, accountFilter string) ([]ioriclient.KanameProject, error) {
	catalog, err := readProjectCatalog(ctx, profileName, accountFilter)
	if err != nil {
		return nil, catalogLoginHint(profileName, err)
	}
	defer catalog.kaname.CloseIdleConnections()
	return catalog.projects, nil
}

func listIoriAccounts(ctx context.Context, profileName string) ([]ioriclient.KanameAccount, error) {
	catalog, err := openKanameCatalog(ctx, profileName)
	if err != nil {
		return nil, catalogLoginHint(profileName, err)
	}
	defer catalog.kaname.CloseIdleConnections()
	accounts, err := catalog.kaname.ListKanameAccounts(ctx, "user:"+catalog.userID)
	if err != nil {
		return nil, catalogLoginHint(profileName, err)
	}
	return accounts, nil
}

func catalogLoginHint(profileName string, err error) error {
	switch {
	case errors.Is(err, errProjectCatalogFileMode):
		return fmt.Errorf("%w. Unset IORI_TOKEN_FILE and IORI_VAULT_* before running iori auth login and iori auth login --registration for the selected profile", err)
	case errors.Is(err, errProjectCatalogPrimaryLogin), errors.Is(err, ioriclient.ErrObserverPreflightAuthentication):
		return fmt.Errorf("%w. Run iori auth login --profile %s", err, profileName)
	case ioriclient.ExitCode(err) == 3:
		return fmt.Errorf("%w. Run iori auth login --registration --profile %s with the current Iori user", err, profileName)
	default:
		return err
	}
}

func readProjectCatalog(ctx context.Context, name, accountFilter string) (*projectCatalog, error) {
	catalog, err := openKanameCatalog(ctx, name)
	if err != nil {
		return nil, err
	}
	catalog.projects, err = catalog.kaname.ListKanameProjects(ctx, "user:"+catalog.userID, accountFilter)
	if err != nil {
		catalog.kaname.CloseIdleConnections()
		return nil, err
	}
	return catalog, nil
}

func openKanameCatalog(ctx context.Context, name string) (*projectCatalog, error) {
	if _, file := os.LookupEnv("IORI_TOKEN_FILE"); file || vaultFileMode() {
		return nil, errProjectCatalogFileMode
	}
	path, err := profilePath(name)
	if err != nil {
		return nil, err
	}
	primary, err := loadProfile(path)
	if err != nil {
		return nil, err
	}
	native, err := primary.registrationLoginProfile()
	if err != nil {
		return nil, err
	}
	verifier, err := primary.verifier()
	if err != nil {
		return nil, err
	}
	primaryPath, err := credentialPath(name)
	if err != nil {
		return nil, err
	}
	primarySource := verifiedStoredCredentialProvider(verifier, primary, primaryPath, false)
	current, err := primarySource(ctx)
	userID, user := strings.CutPrefix(current.Credential.SubjectID, "user:")
	if err != nil || !user || !ids.IsValid(userID, "usr") {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errProjectCatalogPrimaryLogin
	}
	if err := checkCredentialAccount(ctx, current.ActiveAccount, "Iori"); err != nil {
		return nil, fmt.Errorf("%w: %w", errProjectCatalogPrimaryLogin, err)
	}
	actor := credentialActor(current.Credential)
	nativeCredentials, err := primary.registrationCredentialProvider(name, actor, verifier, native)
	if err != nil {
		return nil, err
	}
	kaname, err := ioriclient.NewChildRegistrationClient(ioriclient.ChildRegistrationConfig{
		Origin: native.Audience, CAFile: native.CAFile, Credentials: nativeCredentials,
		GrantAccounts: primary.Registration.GrantAccounts,
	})
	if err != nil {
		return nil, err
	}
	return &projectCatalog{
		kaname: kaname, primary: primary, actor: actor, userID: userID,
		primaryCredentials: boundPrimaryBrowserCredential(primarySource, actor), registrationOrigin: native.Audience,
	}, nil
}
