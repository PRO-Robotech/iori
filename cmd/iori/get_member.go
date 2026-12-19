// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func runGetAccountMember(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	catalog, err := openKanameCatalog(ctx, cmd.profile)
	if err != nil {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	defer catalog.kaname.CloseIdleConnections()
	member, err := catalog.kaname.GetKanameMembership(ctx, "user:"+catalog.userID, cmd.parentID, cmd.resourceID)
	if err != nil {
		return reportCatalogError(stderr, catalogLoginHint(cmd.profile, err))
	}
	if err := writeAccountMember(stdout, cmd.output, member); err != nil {
		fmt.Fprintln(stderr, "cannot write the Kaname account membership")
		return 1
	}
	return 0
}

func writeAccountMember(out io.Writer, format string, member ioriclient.KanameMembership) error {
	if format == "json" {
		return json.NewEncoder(out).Encode(member)
	}
	table := resourceTable{kind: "member", header: []string{"STATE", "USER ID", "ACCOUNT ID"}}
	row := []string{member.State, member.UserID, member.AccountID}
	if format == "wide" {
		table.header = append(table.header, "MEMBERSHIP ID")
		row = append(row, member.MembershipID)
	}
	table.add(row...)
	return table.write(out, format)
}
