// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"strconv"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func writeAssignmentCatalog(out io.Writer, format string, view *ioriv1.AssignmentView) error {
	address := view.GetAddress()
	switch format {
	case "json":
		return writeResult(out, "assignment get", view)
	case "name":
		_, err := fmt.Fprintf(out, "assignment/%s\n", address.GetEnvironmentId())
		return err
	}
	latest, active := view.GetPending(), view.GetActive()
	if latest == nil {
		latest = active
	}
	table := resourceTable{header: []string{"STATE", "GENERATION", "CONTROLLER ID"}}
	row := []string{view.GetState(), strconv.FormatInt(view.GetLastGeneration(), 10), latest.GetControllerSubjectId()}
	if format == "wide" {
		table.header = append(table.header, "ENV ID", "PLAN", "ACTIVE GENERATION", "ACTIVE CONTROLLER ID")
		activeGeneration := ""
		if active != nil {
			activeGeneration = strconv.FormatInt(active.GetGeneration(), 10)
		}
		row = append(row, address.GetEnvironmentId(), view.GetPlanState(), activeGeneration, active.GetControllerSubjectId())
	}
	table.add(row...)
	return table.write(out, format)
}
