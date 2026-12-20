// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	errNamedProject  = errors.New("Select a project with iori context use --project project/ID. Find it with iori get projects")
	errNamedApp      = errors.New("select an application with iori context use --app app/NAME. Find it with iori get apps")
	errNamedMissing  = errors.New("no visible confirmed resource with that exact name in the selected scope")
	errNamedMultiple = errors.New("the name has more than one visible match in the selected scope. Use an exact resource ID")
	errNamedScope    = errors.New("Iori returned a resource outside the requested name or scope")
)

func validEnvironmentSelection(value string) bool {
	return jwsv1.ValidEnvironmentID(value) || validContextName(value)
}

func validApplicationSelection(value string) bool {
	return jwsv1.ValidApplicationID(value) || validContextName(value)
}

func validContextName(value string) bool {
	// Reserve both ID prefixes, including malformed IDs. Never retry an ID
	// as a name, even when a resource was registered with such a label.
	return ioriclient.ValidCatalogName(value) && !strings.HasPrefix(value, "ien-") && !strings.HasPrefix(value, "iap-")
}

func openSelectedResourceSession(ctx context.Context, selected selectedContext, mode profileMode,
) (context.Context, profileSession, int, error) {
	if mode == singleExchange {
		mode = boundReads
	}
	ctx = context.WithValue(ctx, profileContextKey{}, selected)
	session, code, err := profileClient(ctx, selected.Profile, mode)
	if err != nil {
		return ctx, session, code, err
	}
	return context.WithValue(ctx, specMutationAccountKey{}, session.activeAccount), session, 0, nil
}

func openResourceSession(ctx context.Context, profile string, mode profileMode, scoped bool, stderr io.Writer,
) (context.Context, profileSession, contextScope, int) {
	var scope contextScope
	var session profileSession
	var code int
	var err error
	if scoped {
		selected, readErr := readSelectedContext(profile)
		if readErr != nil || selected.Scope.ProjectID == "" {
			fmt.Fprintln(stderr, errNamedProject)
			return ctx, session, scope, 2
		}
		scope = selected.Scope
		ctx, session, code, err = openSelectedResourceSession(ctx, selected, mode)
	} else {
		session, code, err = profileClient(ctx, profile, mode)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
	}
	return ctx, session, scope, code
}

type namedCatalogObject interface {
	GetName() string
	GetAccountId() string
	GetProjectId() string
	GetRegistration() string
}

func findContextCatalogName[T namedCatalogObject](scope contextScope, name string,
	read func(ioriclient.CatalogPage) ([]T, string, ioriclient.ResponseMeta, error),
) (T, ioriclient.ResponseMeta, error) {
	var empty, match T
	var page ioriclient.CatalogPage
	var meta ioriclient.ResponseMeta
	seen := make(map[string]bool)
	found := false
	for range 100 {
		items, next, response, err := read(page)
		meta = response
		if err != nil {
			return empty, meta, err
		}
		for _, item := range items {
			if item.GetName() != name || !matchesContextScope(scope, item) {
				return empty, meta, errNamedScope
			}
			if found {
				return empty, meta, errNamedMultiple
			}
			match, found = item, true
		}
		if next == "" {
			if !found || match.GetRegistration() != "confirmed" {
				return empty, meta, errNamedMissing
			}
			return match, meta, nil
		}
		if seen[next] {
			break
		}
		seen[next] = true
		page.Token = &next
	}
	return empty, meta, errors.New("Iori did not return a complete exact-name catalog")
}

func matchesContextScope(scope contextScope, object namedCatalogObject) bool {
	return object.GetAccountId() == scope.AccountID && object.GetProjectId() == scope.ProjectID
}

func matchesSelectedName(scope contextScope, object namedCatalogObject, name string) bool {
	return matchesContextScope(scope, object) && object.GetName() == name && object.GetRegistration() == "confirmed"
}

func findContextApplication(ctx context.Context, client *ioriclient.Client, scope contextScope, name string,
) (*ioriv1.Application, ioriclient.ResponseMeta, error) {
	return findContextCatalogName(scope, name, func(page ioriclient.CatalogPage) ([]*ioriv1.Application, string, ioriclient.ResponseMeta, error) {
		result, meta, err := client.ListApplicationsByName(ctx, scope.ProjectID, name, page)
		return result.GetApplications(), result.GetNextPageToken(), meta, err
	})
}

func resolveContextApplication(ctx context.Context, client *ioriclient.Client, scope contextScope, selector string,
) (string, ioriclient.ResponseMeta, error) {
	if jwsv1.ValidApplicationID(selector) {
		return selector, ioriclient.ResponseMeta{}, nil
	}
	app, meta, err := findContextApplication(ctx, client, scope, selector)
	return app.GetId(), meta, err
}

func resolveContextEnvironment(ctx context.Context, client *ioriclient.Client, scope contextScope, selector string,
) (string, ioriclient.ResponseMeta, error) {
	if jwsv1.ValidEnvironmentID(selector) {
		return selector, ioriclient.ResponseMeta{}, nil
	}
	environment, meta, err := findContextEnvironment(ctx, client, scope, selector)
	return environment.GetId(), meta, err
}

func findContextEnvironment(ctx context.Context, client *ioriclient.Client, scope contextScope, name string,
) (*ioriv1.Environment, ioriclient.ResponseMeta, error) {
	if scope.ApplicationID == "" {
		return nil, ioriclient.ResponseMeta{}, errNamedApp
	}
	return findContextCatalogName(scope, name, func(page ioriclient.CatalogPage) ([]*ioriv1.Environment, string, ioriclient.ResponseMeta, error) {
		result, meta, err := client.ListEnvironmentsByName(ctx, scope.ApplicationID, name, page)
		return result.GetEnvironments(), result.GetNextPageToken(), meta, err
	})
}

func reportContextNameError(stderr io.Writer, meta ioriclient.ResponseMeta, err error) int {
	code := ioriclient.ExitCode(err)
	switch {
	case errors.Is(err, errNamedProject), errors.Is(err, errNamedApp):
		code = 2
	case errors.Is(err, cliintent.ErrIdentityMismatch):
		code = 3
	case errors.Is(err, errNamedMultiple), errors.Is(err, errCopySameEnvironment):
		code = 6
	case errors.Is(err, errNamedMissing), code == 4, code == 5:
		err = errNamedMissing
		code = 5
	}
	writeRequestError(stderr, meta, err)
	return code
}

func readUsesContext(cmd command) bool {
	switch cmd.name {
	case "app list":
		return cmd.parentID == ""
	case "env list":
		return cmd.parentID == "" || validContextName(cmd.parentID)
	case "app get", "app describe", "env get":
		return validContextName(cmd.resourceID)
	default:
		return validContextName(cmd.envID)
	}
}

func resolveContextRead(ctx context.Context, client *ioriclient.Client, scope *contextScope, cmd *command,
) (ioriclient.ResponseMeta, error) {
	var meta ioriclient.ResponseMeta
	var err error
	switch cmd.name {
	case "app list":
		cmd.parentID = scope.ProjectID
	case "env list":
		if cmd.parentID == "" {
			if scope.ApplicationID == "" {
				return meta, errNamedApp
			}
			cmd.parentID = scope.ApplicationID
		} else {
			cmd.parentID, meta, err = resolveContextApplication(ctx, client, *scope, cmd.parentID)
			scope.ApplicationID = cmd.parentID
		}
	case "app get", "app describe":
		cmd.resourceName = cmd.resourceID
		cmd.resourceID, meta, err = resolveContextApplication(ctx, client, *scope, cmd.resourceName)
	case "env get":
		cmd.resourceName = cmd.resourceID
		cmd.resourceID, meta, err = resolveContextEnvironment(ctx, client, *scope, cmd.resourceName)
	default:
		cmd.envID, meta, err = resolveContextEnvironment(ctx, client, *scope, cmd.envID)
	}
	return meta, err
}

func verifyContextRead(scope contextScope, cmd command, message proto.Message) error {
	switch result := message.(type) {
	case *ioriv1.ListApplicationsResponse:
		for _, app := range result.GetApplications() {
			if !matchesContextScope(scope, app) {
				return errNamedScope
			}
		}
	case *ioriv1.ListEnvironmentsResponse:
		for _, env := range result.GetEnvironments() {
			if !matchesContextScope(scope, env) || env.GetApplicationId() != scope.ApplicationID {
				return errNamedScope
			}
		}
	case *ioriv1.Application:
		if !matchesSelectedName(scope, result, cmd.resourceName) {
			return errNamedScope
		}
	case *ioriv1.EnvironmentView:
		env := result.GetEnvironment()
		if !matchesSelectedName(scope, env, cmd.resourceName) || env.GetApplicationId() != scope.ApplicationID {
			return errNamedScope
		}
	}
	return nil
}
