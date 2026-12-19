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
	primaryCredentials ioriclient.CredentialProvider
	userID             string
	registrationOrigin string
}

func listIoriProjects(ctx context.Context, profileName string) ([]ioriclient.KanameProject, error) {
	catalog, err := readProjectCatalog(ctx, profileName)
	switch {
	case errors.Is(err, errProjectCatalogFileMode):
		return nil, fmt.Errorf("%w. Unset IORI_TOKEN_FILE and IORI_VAULT_* before running iori auth login and iori auth login --registration for the selected profile", err)
	case errors.Is(err, errProjectCatalogPrimaryLogin):
		return nil, fmt.Errorf("%w. Run iori auth login --profile %s", err, profileName)
	case ioriclient.ExitCode(err) == 3:
		return nil, fmt.Errorf("%w. Run iori auth login --registration --profile %s with the current Iori user", err, profileName)
	case err != nil:
		return nil, err
	}
	defer catalog.kaname.CloseIdleConnections()
	return catalog.projects, nil
}

func readProjectCatalog(ctx context.Context, name string) (*projectCatalog, error) {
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
	primaryCredentials := storedCredentialProvider(verifier, primary, primaryPath, false)
	current, err := primaryCredentials(ctx)
	userID, user := strings.CutPrefix(current.SubjectID, "user:")
	if err != nil || !user || !ids.IsValid(userID, "usr") {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errProjectCatalogPrimaryLogin
	}
	actor := credentialActor(current)
	nativeCredentials, err := primary.registrationCredentialProvider(name, actor, verifier, native)
	if err != nil {
		return nil, err
	}
	kaname, err := ioriclient.NewChildRegistrationClient(ioriclient.ChildRegistrationConfig{
		Origin: native.Audience, CAFile: native.CAFile, Credentials: nativeCredentials,
	})
	if err != nil {
		return nil, err
	}
	projects, err := kaname.ListKanameProjects(ctx, actor.SubjectID)
	if err != nil {
		kaname.CloseIdleConnections()
		return nil, err
	}
	return &projectCatalog{
		projects: projects, kaname: kaname, primary: primary, userID: userID,
		primaryCredentials: actorProvider(primaryCredentials, actor), registrationOrigin: native.Audience,
	}, nil
}
