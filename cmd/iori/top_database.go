// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func runTopDatabase(ctx context.Context, c *ioriclient.Client, cmd command, stdout, stderr io.Writer) int {
	order, revision, code := resolveDatabaseOrder(ctx, c, cmd, stderr)
	if code != 0 {
		return code
	}
	result, meta, err := c.ReadDatabaseMetrics(ctx, cmd.envID, order.RequestID, order.SourceID, cmd.databaseWindow)
	if err != nil {
		writeRequestError(stderr, meta, err)
		code := ioriclient.ExitCode(err)
		if code == 5 || meta.HTTPStatus == 503 {
			fmt.Fprintf(stderr, "Check iori describe database %s --env %s and retry after PostgreSQL is Ready.\n", order.RequestID, cmd.envID)
		}
		return code
	}
	if result.Revision < revision {
		fmt.Fprintln(stderr, "Iori returned an older database revision. Read the database catalog again.")
		return 1
	}
	if err := writeDatabaseMetrics(stdout, cmd.output, result); err != nil {
		fmt.Fprintln(stderr, "Could not write Iori database metrics.")
		return 1
	}
	return 0
}

var databaseMetricLabels = map[string]string{
	contract.DatabaseSizeBytes:      "Size (bytes)",
	contract.TransactionsCommitted:  "Commits (total)",
	contract.TransactionsRolledBack: "Rollbacks (total)",
	contract.BlocksHit:              "Block hits (total)",
	contract.BlocksRead:             "Blocks read (total)",
	contract.TemporaryBytes:         "Temp bytes (total)",
	contract.Deadlocks:              "Deadlocks (total)",
}

// Each sample belongs to its actual scrape. Keep per-metric timestamps even
// when only some queries ran. Totals may decrease after a statistics reset.
func writeDatabaseMetrics(out io.Writer, format string, result contract.PublicResponse) error {
	if format == "json" {
		return json.NewEncoder(out).Encode(result)
	}
	if _, err := fmt.Fprintf(out, "PostgreSQL %s  env/%s  revision %d  current primary\n", result.RequestID, result.EnvironmentID, result.Revision); err != nil {
		return err
	}
	table := resourceTable{header: []string{"METRIC", "VALUE", "OBSERVED AT (UTC)"}}
	if format != "wide" {
		table.header = append(table.header, "SAMPLES")
	}
	anySamples := false
	for _, series := range result.Series {
		label := databaseMetricLabels[series.Metric]
		n := len(series.Samples)
		anySamples = anySamples || n > 0
		row := func(i int) []string {
			if i < 0 {
				return []string{label, "-", "-"}
			}
			sample := series.Samples[i]
			return []string{label, strconv.FormatFloat(sample.Value, 'f', -1, 64), time.UnixMilli(sample.TimestampMillis).UTC().Format(time.RFC3339Nano)}
		}
		if format != "wide" {
			table.add(append(row(n-1), strconv.Itoa(n))...)
		} else if n == 0 {
			table.add(row(-1)...)
		} else {
			for i := range series.Samples {
				table.add(row(i)...)
			}
		}
	}
	if !anySamples {
		_, err := fmt.Fprintln(out, "No PostgreSQL samples from the current primary in this window. Wait for the next scrape or try a longer --since.")
		return err
	}
	return table.write(out, format)
}
