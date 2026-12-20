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
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	errDatabaseOrderTargets  = errors.New("Iori PostgreSQL orders and registration targets do not match")
	errDatabaseOrderNotFound = errors.New("database order not found in the selected environment. Use iori get databases --env ENV_ID")
)

type databaseOrderCatalogEntry struct {
	RequestID string `json:"requestId"`
	Class     string `json:"class"`
	SourceID  string `json:"sourceId"`
}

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

func selectedDatabaseOrder(view *ioriv1.EnvironmentView, envID, arg string) (databaseOrderCatalogEntry, error) {
	var empty databaseOrderCatalogEntry
	if view.GetEnvironment().GetId() != envID || view.GetEnvironment().GetRegistration() != "confirmed" {
		return empty, errDatabaseOrderTargets
	}
	entries, err := databaseOrderCatalog(view)
	if err != nil {
		return empty, err
	}
	for _, order := range entries {
		if arg == order.RequestID || arg == "database/"+order.SourceID {
			return order, nil
		}
	}
	return empty, errDatabaseOrderNotFound
}

func databaseOrderCatalog(view *ioriv1.EnvironmentView) ([]databaseOrderCatalogEntry, error) {
	current := view.GetCurrent()
	declaration := current.GetSpec()
	if view.GetEnvironment() == nil || (current != nil && declaration == nil) {
		return nil, fmt.Errorf("%w: incomplete environment response", errDatabaseOrderTargets)
	}

	requests, targets := declaration.GetDatabaseRequests(), view.GetDatabaseOrderTargets()
	hasOrders := len(requests) > 0
	schemaRequiresOrders := declaration.GetSchemaVersion() == "2"
	if len(requests) > spec.MaxDatabaseRequests || hasOrders != schemaRequiresOrders {
		return nil, errDatabaseOrderTargets
	}
	// GET may omit targets when the installation has no database owner.
	// A catalog of existing orders requires their published source IDs.
	if hasOrders && len(targets) == 0 {
		return nil, fmt.Errorf("%w: no registration targets were published", errDatabaseOrderTargets)
	}
	if len(requests) != len(targets) {
		return nil, errDatabaseOrderTargets
	}

	entries := make([]databaseOrderCatalogEntry, 0, len(requests))
	seenSources := make(map[string]struct{}, len(targets))
	for i, order := range requests {
		requestID, class := order.GetId(), order.GetClass()
		target := targets[i]
		sourceID := target.GetSourceId()
		if !databaseidentity.ValidRequestID(requestID) || class != spec.DatabaseClassPostgresSmall ||
			target.GetRequestId() != requestID || !databaseidentity.ValidSourceID(sourceID) ||
			(i > 0 && requestID <= entries[i-1].RequestID) {
			return nil, errDatabaseOrderTargets
		}
		if _, duplicate := seenSources[sourceID]; duplicate {
			return nil, errDatabaseOrderTargets
		}
		seenSources[sourceID] = struct{}{}
		entries = append(entries, databaseOrderCatalogEntry{RequestID: requestID, Class: class, SourceID: sourceID})
	}

	return entries, nil
}

func writeDatabaseOrderCatalog(out io.Writer, format, sourceID string, view *ioriv1.EnvironmentView) error {
	entries, err := databaseOrderCatalog(view)
	if err != nil {
		return err
	}

	if sourceID != "" {
		pos := slices.IndexFunc(entries, func(entry databaseOrderCatalogEntry) bool { return entry.SourceID == sourceID })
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
			Databases []databaseOrderCatalogEntry `json:"databases"`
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
