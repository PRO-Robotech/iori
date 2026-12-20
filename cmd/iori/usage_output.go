// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

func writeWorkloadUsage(out io.Writer, format string, view contract.Snapshot) error {
	if format == "json" {
		return json.NewEncoder(out).Encode(view)
	}
	if view.Revision == 0 {
		_, err := fmt.Fprintf(out, "No revision deployed to env/%s. Resource usage is available after a worker or web component starts.\n", view.Address.EnvironmentID)
		return err
	}
	if _, err := fmt.Fprintf(out, "env/%s revision %d\n", view.Address.EnvironmentID, view.Revision); err != nil {
		return err
	}
	table := resourceTable{header: []string{"COMPONENT", "KIND", "STATE", "CPU (m)", "MEMORY (MiB)", "SAMPLED THROUGH (UTC)", "USAGE"}}
	if format == "wide" {
		table.header = append(table.header, "PODS", "SAMPLED FROM (UTC)")
	}
	for _, component := range view.Components {
		row := []string{component.ID, component.Kind, component.State, "-", "-", "-", workloadUsageGuidance(component.Status)}
		pods, from := "-", "-"
		if usage := component.Usage; usage != nil {
			row[3] = strconv.FormatFloat(*usage.CPUMillicores, 'g', 5, 64)
			row[4] = strconv.FormatFloat(float64(*usage.MemoryWorkingSetBytes)/(1<<20), 'g', 5, 64)
			row[5] = usage.SampledThrough.UTC().Format(time.RFC3339)
			pods, from = strconv.Itoa(usage.PodCount), usage.SampledFrom.UTC().Format(time.RFC3339)
		}
		if format == "wide" {
			row = append(row, pods, from)
		}
		table.add(row...)
	}
	return table.write(out, format)
}

func workloadUsageGuidance(status string) string {
	switch status {
	case contract.Available:
		return "sampled"
	case contract.Unassigned:
		return "waiting for a controller assignment"
	case contract.AwaitingOwner:
		return "waiting for two current reports for the same Pods"
	case contract.OwnerChanged:
		return "waiting for reports after the workload changed"
	case contract.NoSamples:
		return "waiting for samples for every verified Pod"
	case contract.SourceOffline:
		return "metrics source unavailable"
	case contract.SourceDisabled:
		return "resource metrics are unconfigured for this placement"
	case contract.Suspended:
		return "suspended"
	case contract.UnsupportedKind:
		return "available for web and worker components"
	default:
		return ""
	}
}
