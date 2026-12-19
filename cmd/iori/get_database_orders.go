// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var errDatabaseOrderTargets = errors.New("Iori PostgreSQL orders and registration targets do not match")

type databaseOrderCatalogEntry struct {
	RequestID string `json:"requestId"`
	Class     string `json:"class"`
	SourceID  string `json:"sourceId"`
}

func writeDatabaseOrderCatalog(out io.Writer, format string, view *ioriv1.EnvironmentView) error {
	current := view.GetCurrent()
	declaration := current.GetSpec()
	if view.GetEnvironment() == nil || (current != nil && declaration == nil) {
		return fmt.Errorf("%w: incomplete environment response", errDatabaseOrderTargets)
	}

	requests, targets := declaration.GetDatabaseRequests(), view.GetDatabaseOrderTargets()
	hasOrders := len(requests) > 0
	schemaRequiresOrders := declaration.GetSchemaVersion() == "2"
	if len(requests) > spec.MaxDatabaseRequests || hasOrders != schemaRequiresOrders {
		return errDatabaseOrderTargets
	}
	// GET may omit targets when the installation has no database owner.
	// A catalog of existing orders requires their published source IDs.
	if hasOrders && len(targets) == 0 {
		return fmt.Errorf("%w: no registration targets were published", errDatabaseOrderTargets)
	}
	if len(requests) != len(targets) {
		return errDatabaseOrderTargets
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
			return errDatabaseOrderTargets
		}
		if _, duplicate := seenSources[sourceID]; duplicate {
			return errDatabaseOrderTargets
		}
		seenSources[sourceID] = struct{}{}
		entries = append(entries, databaseOrderCatalogEntry{RequestID: requestID, Class: class, SourceID: sourceID})
	}

	if format == "json" {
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
