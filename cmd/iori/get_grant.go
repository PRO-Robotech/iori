// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func runGetProjectGrant(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	catalog, err := openKanameCatalog(ctx, cmd.profile)
	if err != nil {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	defer catalog.kaname.CloseIdleConnections()
	subject := "user:" + catalog.userID
	if cmd.name == "grant list" {
		grants, err := catalog.kaname.ListKanameProjectGrants(ctx, subject, cmd.parentID)
		if err != nil {
			return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
		}
		return reportGrantOutput(stderr, writeProjectGrantList(stdout, cmd.output, grants))
	}
	grant, err := catalog.kaname.GetKanameProjectGrant(ctx, subject, cmd.parentID, cmd.resourceID)
	if err != nil {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	return reportGrantOutput(stderr, writeProjectGrant(stdout, cmd.output, grant))
}

func reportGrantOutput(stderr io.Writer, err error) int {
	if err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori project grant")
		return 1
	}
	return 0
}

func writeProjectGrant(out io.Writer, format string, grant ioriclient.KanameProjectGrantDetails) error {
	if format == "json" {
		return json.NewEncoder(out).Encode(grant)
	}
	return writeGrantTable(out, format, []ioriclient.KanameProjectGrantDetails{grant})
}

func writeProjectGrantList(out io.Writer, format string, grants []ioriclient.KanameProjectGrantDetails) error {
	if format == "json" {
		if grants == nil {
			grants = []ioriclient.KanameProjectGrantDetails{}
		}
		return json.NewEncoder(out).Encode(struct {
			Grants []ioriclient.KanameProjectGrantDetails `json:"grants"`
		}{Grants: grants})
	}
	return writeGrantTable(out, format, grants)
}

func writeGrantTable(out io.Writer, format string, grants []ioriclient.KanameProjectGrantDetails) error {
	table := resourceTable{kind: "grant", header: []string{"STATUS", "ID", "ROLE", "SUBJECT", "TARGETS"}}
	if format == "wide" {
		table.header = append(table.header, "ROLE ID", "TARGET TYPE", "PROJECT ID")
	}
	for _, grant := range grants {
		targets := make([]string, 0, len(grant.Targets))
		for _, target := range grant.Targets {
			targets = append(targets, target.Type+"/"+target.ID)
		}
		row := []string{grant.Status, grant.BindingID, grantRoleName(grant.RoleID),
			grant.SubjectType + "/" + grant.SubjectID, strings.Join(targets, ", ")}
		if format == "wide" {
			row = append(row, grant.RoleID, grant.TargetType, grant.ProjectID)
		}
		table.add(row...)
	}
	return table.write(out, format)
}

func grantRoleName(id string) string {
	switch id {
	case ioriclient.ProjectGrantViewerRole:
		return "iam.project.view"
	case ioriclient.ProjectGrantObserverRole:
		return "iori.observer"
	case ioriclient.ProjectGrantControllerRole:
		return "iori.controller"
	case ioriclient.ProjectGrantOperatorRole:
		return "iori.operator"
	case ioriclient.ProjectGrantDatabaseMigratorRole:
		return "iori.database_migrator"
	case ioriclient.ProjectGrantImageUserRole:
		return "iori.image_user"
	case ioriclient.ProjectGrantImagePublisherRole:
		return "iori.image_publisher"
	}
	return id
}
