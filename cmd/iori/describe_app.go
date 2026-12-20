// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type applicationCatalog interface {
	GetApplication(context.Context, string) (*ioriv1.Application, ioriclient.ResponseMeta, error)
	ListEnvironments(context.Context, string, ioriclient.CatalogPage) (*ioriv1.ListEnvironmentsResponse, ioriclient.ResponseMeta, error)
}

type describedApplication struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	AccountID    string `json:"accountId"`
	ProjectID    string `json:"projectId"`
	Registration string `json:"registration"`
	CreatedAt    string `json:"createdAt"`
}

type applicationDescription struct {
	Application  describedApplication   `json:"application"`
	Environments []describedEnvironment `json:"environments"`
}

// Read every visible page before printing a complete environment inventory.
func runDescribeApplication(ctx context.Context, client applicationCatalog, cmd command, stdout, stderr io.Writer) int {
	app, meta, err := client.GetApplication(ctx, cmd.resourceID)
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	if cmd.resourceName != "" {
		selected, ok := ctx.Value(profileContextKey{}).(selectedContext)
		if !ok || !matchesSelectedName(selected.Scope, app, cmd.resourceName) {
			return reportContextNameError(stderr, meta, errNamedScope)
		}
	}
	view := applicationDescription{
		Application: describedApplication{ID: app.GetId(), Name: app.GetName(), AccountID: app.GetAccountId(), ProjectID: app.GetProjectId(),
			Registration: app.GetRegistration(), CreatedAt: catalogCreated(app.GetCreatedAt())},
		Environments: []describedEnvironment{},
	}
	size := int32(100)
	page := ioriclient.CatalogPage{Size: &size}
	seenIDs, cursors := map[string]bool{}, map[string]bool{}
	for {
		result, meta, err := client.ListEnvironments(ctx, app.GetId(), page)
		if err != nil {
			writeRequestError(stderr, meta, err)
			return ioriclient.ExitCode(err)
		}
		for _, env := range result.GetEnvironments() {
			if env.GetApplicationId() != app.GetId() || env.GetAccountId() != app.GetAccountId() ||
				env.GetProjectId() != app.GetProjectId() || seenIDs[env.GetId()] {
				fmt.Fprintln(stderr, "The environment list changed or does not match the application. Repeat describe app.")
				return 1
			}
			seenIDs[env.GetId()] = true
			view.Environments = append(view.Environments, describedEnvironment{
				ID: env.GetId(), Name: env.GetName(), ApplicationID: env.GetApplicationId(),
				AccountID: env.GetAccountId(), ProjectID: env.GetProjectId(), Registration: env.GetRegistration(), CreatedAt: catalogCreated(env.GetCreatedAt()),
			})
		}
		if result.NextPageToken == nil {
			break
		}
		next := result.GetNextPageToken()
		if next == "" || cursors[next] || len(cursors) >= 99 {
			fmt.Fprintln(stderr, "Could not verify a complete environment list. Use get envs --app APP_ID with pagination.")
			return 1
		}
		cursors[next] = true
		page.Token = &next
	}
	if err := writeApplicationDescription(stdout, cmd.output, view); err != nil {
		fmt.Fprintln(stderr, "cannot write the application description")
		return 1
	}
	return 0
}

func writeApplicationDescription(out io.Writer, format string, view applicationDescription) error {
	if format == "json" {
		return json.NewEncoder(out).Encode(view)
	}
	app := view.Application
	var result bytes.Buffer
	fmt.Fprintf(&result, "Name:          %s\nApplication:   app/%s\nAccount:       account/%s\nProject:       project/%s\nRegistration:  %s\nCreated:       %s\n", catalogCell(app.Name), app.ID, app.AccountID, app.ProjectID, app.Registration, app.CreatedAt)
	if len(view.Environments) == 0 {
		fmt.Fprintln(&result, "\nNo visible environments.")
	} else {
		fmt.Fprintln(&result, "\nEnvironments")
		table := resourceTable{kind: "env", header: []string{"NAME", "RESOURCE", "REGISTRATION", "CREATED"}}
		for _, env := range view.Environments {
			table.add(env.Name, "env/"+env.ID, env.Registration, env.CreatedAt)
		}
		if err := table.write(&result, "table"); err != nil {
			return err
		}
		fmt.Fprintln(&result, "\nUse describe env/ENV_ID for the deployed revision and diagnostics.")
	}
	_, err := result.WriteTo(out)
	return err
}
