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
	grant, err := catalog.kaname.GetKanameProjectGrant(ctx, "user:"+catalog.userID, cmd.parentID, cmd.resourceID)
	if err != nil {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	if err := writeProjectGrant(stdout, cmd.output, grant); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori project grant")
		return 1
	}
	return 0
}

func writeProjectGrant(out io.Writer, format string, grant ioriclient.KanameProjectGrantDetails) error {
	if format == "json" {
		return json.NewEncoder(out).Encode(grant)
	}
	targets := make([]string, 0, len(grant.Targets))
	for _, target := range grant.Targets {
		targets = append(targets, target.Type+"/"+target.ID)
	}
	table := resourceTable{kind: "grant", header: []string{"STATUS", "ID", "ROLE ID", "SUBJECT TYPE", "SUBJECT ID", "TARGET TYPE", "TARGETS"}}
	row := []string{grant.Status, grant.BindingID, grant.RoleID, grant.SubjectType, grant.SubjectID, grant.TargetType, strings.Join(targets, ", ")}
	if format == "wide" {
		table.header = append(table.header, "PROJECT ID")
		row = append(row, grant.ProjectID)
	}
	table.add(row...)
	return table.write(out, format)
}
