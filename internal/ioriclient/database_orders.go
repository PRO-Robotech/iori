// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"errors"
	"fmt"

	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var (
	ErrDatabaseOrderTargets  = errors.New("Iori PostgreSQL orders and registration targets do not match")
	ErrDatabaseOrderNotFound = errors.New("database order not found in the selected environment. Use iori get databases --env ENV_ID")
)

// DatabaseOrder identifies a declared order and its Iori registration target.
type DatabaseOrder struct {
	RequestID string `json:"requestId"`
	Class     string `json:"class"`
	SourceID  string `json:"sourceId"`
}

// SelectedDatabaseOrder resolves an order within its confirmed environment.
func SelectedDatabaseOrder(view *ioriv1.EnvironmentView, envID, arg string) (DatabaseOrder, error) {
	var empty DatabaseOrder
	if view.GetEnvironment().GetId() != envID || view.GetEnvironment().GetRegistration() != "confirmed" {
		return empty, ErrDatabaseOrderTargets
	}
	entries, err := DatabaseOrderCatalog(view)
	if err != nil {
		return empty, err
	}
	for _, order := range entries {
		if arg == order.RequestID || arg == "database/"+order.SourceID {
			return order, nil
		}
	}
	return empty, ErrDatabaseOrderNotFound
}

// DatabaseOrderCatalog verifies the correspondence between orders and registration targets.
func DatabaseOrderCatalog(view *ioriv1.EnvironmentView) ([]DatabaseOrder, error) {
	current := view.GetCurrent()
	declaration := current.GetSpec()
	if view.GetEnvironment() == nil || (current != nil && declaration == nil) {
		return nil, fmt.Errorf("%w: incomplete environment response", ErrDatabaseOrderTargets)
	}

	requests, targets := declaration.GetDatabaseRequests(), view.GetDatabaseOrderTargets()
	hasOrders := len(requests) > 0
	schemaRequiresOrders := declaration.GetSchemaVersion() == "2"
	if len(requests) > spec.MaxDatabaseRequests || hasOrders != schemaRequiresOrders {
		return nil, ErrDatabaseOrderTargets
	}
	// GET may omit targets when the installation has no database owner.
	// A catalog of existing orders requires their published source IDs.
	if hasOrders && len(targets) == 0 {
		return nil, fmt.Errorf("%w: no registration targets were published", ErrDatabaseOrderTargets)
	}
	if !validOrderTargets(view) {
		return nil, ErrDatabaseOrderTargets
	}
	entries := make([]DatabaseOrder, 0, len(targets))
	for index, target := range targets {
		entries = append(entries, DatabaseOrder{
			RequestID: target.GetRequestId(), Class: requests[index].GetClass(), SourceID: target.GetSourceId(),
		})
	}
	return entries, nil
}
