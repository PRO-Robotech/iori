// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	errDatabaseOrderTargets  = ioriclient.ErrDatabaseOrderTargets
	errDatabaseOrderNotFound = ioriclient.ErrDatabaseOrderNotFound
)

func runGetDatabaseOrders(ctx context.Context, client *ioriclient.Client, cmd command, stdout, stderr io.Writer) int {
	view, meta, err := client.GetEnvironment(ctx, cmd.envID)
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	err = writeDatabaseOrderCatalog(stdout, cmd.output, cmd.resourceID, view)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errDatabaseOrderNotFound):
		fmt.Fprintln(stderr, err)
		return 5
	case errors.Is(err, errDatabaseOrderTargets):
		fmt.Fprintln(stderr, err)
	default:
		fmt.Fprintln(stderr, "cannot write the Iori response")
	}
	return 1
}

// The request ID names the order within an environment. Only the typed
// resource printed by get -o name can select a registration by source ID.
func validOrderArgument(value string) bool {
	if source, typed := strings.CutPrefix(value, "database/"); typed {
		return databaseidentity.ValidSourceID(source)
	}
	return databaseidentity.ValidRequestID(value)
}

func selectedDatabaseOrder(view *ioriv1.EnvironmentView, envID, arg string) (ioriclient.DatabaseOrder, error) {
	return ioriclient.SelectedDatabaseOrder(view, envID, arg)
}

func writeDatabaseOrderCatalog(out io.Writer, format, sourceID string, view *ioriv1.EnvironmentView) error {
	entries, err := ioriclient.DatabaseOrderCatalog(view)
	if err != nil {
		return err
	}

	if sourceID != "" {
		pos := slices.IndexFunc(entries, func(entry ioriclient.DatabaseOrder) bool { return entry.SourceID == sourceID })
		if pos < 0 {
			return errDatabaseOrderNotFound
		}
		entries = entries[pos : pos+1]
	}
	if format == "json" {
		if sourceID != "" {
			return json.NewEncoder(out).Encode(entries[0])
		}
		return json.NewEncoder(out).Encode(struct {
			Databases []ioriclient.DatabaseOrder `json:"databases"`
		}{Databases: entries})
	}
	table := resourceTable{kind: "database", header: []string{"REQUEST ID", "SOURCE ID", "CLASS"}}
	wide := format == "wide"
	if wide {
		table.header = append(table.header, "ENV ID", "REVISION")
	}
	for _, entry := range entries {
		row := []string{entry.RequestID, entry.SourceID, entry.Class}
		if wide {
			row = append(row, view.GetEnvironment().GetId(), catalogRevision(view))
		}
		table.add(row...)
	}
	return table.write(out, format)
}
