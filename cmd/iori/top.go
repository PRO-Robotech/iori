// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func parseTop(cmd *command, flags *commandFlags, args []string) (command, error) {
	var since, step, start, end, databaseEnv string
	singleStringFlag(flags, "env", &databaseEnv)
	singleStringFlag(flags, "since", &since)
	singleStringFlag(flags, "step", &step)
	singleStringFlag(flags, "start", &start)
	singleStringFlag(flags, "end", &end)
	flags.BoolVar(&cmd.resources, "resources", false, "show current verified CPU and memory usage")
	bad := errors.New("specify an environment ID or an exact name in the selected application. Use iori top --help")
	names, err := flags.parseArgs(args, true)
	if err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "table", "wide", "json"); err != nil {
		return *cmd, err
	}
	cmd.resourceID = databaseStatusSelector(names)
	if cmd.resourceID != "" {
		cmd.envID = resourceArgument("env", databaseEnv)
		if !validEnvironmentSelection(cmd.envID) || !profileName.MatchString(cmd.profile) || cmd.resources || step != "" {
			return *cmd, flags.argumentError("top database requires --env and uses PostgreSQL sample times. Omit --step and --resources")
		}
	} else {
		if databaseEnv != "" {
			return *cmd, flags.argumentError("use top database REQUEST_ID or top database/SOURCE_ID with --env")
		}
		cmd.envID = positionalEnvironmentID(names)
	}
	if !validEnvironmentSelection(cmd.envID) || !profileName.MatchString(cmd.profile) {
		return *cmd, bad
	}
	if cmd.resources {
		if since != "" || step != "" || start != "" || end != "" {
			return *cmd, flags.argumentError("--resources reads a current snapshot. Use time window flags for HTTP metrics")
		}
		return *cmd, nil
	}
	now := time.Now()
	q := contract.Query{Metric: contract.RequestRate, End: now.Unix(), Step: 60}
	if start != "" || end != "" {
		if since != "" || start == "" || end == "" {
			return *cmd, flags.argumentError("choose --since or both --start and --end")
		}
		q.Start, q.End = unixLogSecond(start), unixLogSecond(end)
	} else {
		if since == "" {
			since = "15m"
		}
		d, err := time.ParseDuration(since)
		if err != nil || d < 15*time.Second || d > 24*time.Hour || d%time.Second != 0 {
			return *cmd, errors.New("choose a whole-second --since from 15s to 24h")
		}
		q.Start = q.End - int64(d/time.Second)
	}
	if cmd.resourceID != "" {
		cmd.databaseWindow.Start, cmd.databaseWindow.End = q.Start, q.End
		if _, ok := cmd.databaseWindow.Query(now); !ok {
			return *cmd, flags.argumentError("choose a window of up to 24h within the past 7 days")
		}
		return *cmd, nil
	}
	if step == "" && q.Start > 0 && q.Start < q.End {
		q.Step = min(q.Step, q.End-q.Start)
	}
	if step != "" {
		d, err := time.ParseDuration(step)
		if err != nil || d%time.Second != 0 {
			return *cmd, errors.New("choose a whole-second --step from 15s to 1h")
		}
		q.Step = int64(d / time.Second)
	}
	if !q.Valid(now) || q.Step > q.End-q.Start {
		return *cmd, errors.New("use a window within the last 7 days, up to 24h. Choose a step from 15s to 1h within that window, at most 1441 points")
	}
	cmd.metrics = q
	return *cmd, nil
}

type environmentMetrics struct {
	EnvironmentID string            `json:"environmentId"`
	Series        []contract.Series `json:"series"`
}

func runTop(ctx context.Context, c *ioriclient.Client, cmd command, stdout, stderr io.Writer) int {
	if cmd.resourceID != "" {
		return runTopDatabase(ctx, c, cmd, stdout, stderr)
	}
	if cmd.resources {
		snapshot, meta, err := c.ReadWorkloadUsageWithIO(ctx, cmd.envID)
		if err != nil {
			writeRequestError(stderr, meta, err)
			if ioriclient.ExitCode(err) == 5 {
				fmt.Fprintln(stderr, "Check iori describe env/ENV_ID and confirm that the installation supports workload usage.")
			}
			return ioriclient.ExitCode(err)
		}
		if err := writeWorkloadUsage(stdout, cmd.output, snapshot); err != nil {
			fmt.Fprintln(stderr, "Could not write Iori workload usage.")
			return 1
		}
		return 0
	}
	result := environmentMetrics{EnvironmentID: cmd.envID}
	for _, metric := range []string{contract.RequestRate, contract.HTTP5xxRate} {
		q := cmd.metrics
		q.Metric = metric
		series, meta, err := c.ReadApplicationMetrics(ctx, cmd.envID, q)
		if err != nil {
			writeRequestError(stderr, meta, err)
			if ioriclient.ExitCode(err) == 5 {
				fmt.Fprintln(stderr, "Check the environment with iori get env ENV_ID and confirm that HTTP metrics are enabled on the installation.")
			}
			return ioriclient.ExitCode(err)
		}
		result.Series = append(result.Series, series)
	}
	if err := writeEnvironmentMetrics(stdout, cmd.output, result); err != nil {
		fmt.Fprintln(stderr, "Could not write Iori environment metrics.")
		return 1
	}
	return 0
}

// Keep each rate paired with its own observation time. Missing points and
// measured zero are different in an event-driven HTTP series.
func writeEnvironmentMetrics(out io.Writer, format string, m environmentMetrics) error {
	if format == "json" {
		return json.NewEncoder(out).Encode(m)
	}
	if len(m.Series) != 2 {
		return errors.New("missing HTTP series")
	}
	noSamples := len(m.Series[0].Samples) == 0 && len(m.Series[1].Samples) == 0
	var coverageNotes []string
	if noSamples || len(m.Series[0].Coverage) != 0 || len(m.Series[1].Coverage) != 0 {
		for _, series := range m.Series {
			if detail := metricCoverageDetail(series.Query, series.Coverage); detail != "" {
				coverageNotes = append(coverageNotes, series.Metric+"  "+detail)
			}
		}
	}
	if noSamples {
		message := "No HTTP samples for %s in this window. Check route traffic or try a longer --since.\n"
		if len(coverageNotes) != 0 {
			message = "No HTTP samples returned for %s.\n"
		}
		if _, err := fmt.Fprintf(out, message, m.EnvironmentID); err != nil {
			return err
		}
		return writeMetricCoverageNotes(out, coverageNotes)
	}
	table := resourceTable{kind: "environment", header: []string{"ENVIRONMENT", "METRIC", "RATE/S", "OBSERVED AT (UTC)", "SAMPLES"}}
	stamp := func(v int64) string { return time.Unix(v, 0).UTC().Format(time.RFC3339) }
	value := func(v float64) string { return strconv.FormatFloat(v, 'g', 6, 64) }
	if format == "wide" {
		table.header = []string{"ENVIRONMENT", "OBSERVED AT (UTC)", "REQUESTS/S", "HTTP 5XX/S"}
		var next [2]int
		// Merge the two sorted sample lists, skipping unobserved times.
		for next[0] < len(m.Series[0].Samples) || next[1] < len(m.Series[1].Samples) {
			var ts int64
			for i, series := range m.Series {
				if next[i] < len(series.Samples) && (ts == 0 || series.Samples[next[i]].Timestamp < ts) {
					ts = series.Samples[next[i]].Timestamp
				}
			}
			row := []string{m.EnvironmentID, stamp(ts), "", ""}
			for i, series := range m.Series {
				if next[i] < len(series.Samples) && series.Samples[next[i]].Timestamp == ts {
					row[2+i] = value(series.Samples[next[i]].Value)
					next[i]++
				}
			}
			table.add(row...)
		}
	} else {
		for _, series := range m.Series {
			timestamp, rate := "", ""
			if n := len(series.Samples); n != 0 {
				last := series.Samples[n-1]
				timestamp, rate = stamp(last.Timestamp), value(last.Value)
			}
			table.add(m.EnvironmentID, series.Metric, rate, timestamp, strconv.Itoa(len(series.Samples)))
		}
	}
	if err := table.write(out, format); err != nil {
		return err
	}
	return writeMetricCoverageNotes(out, coverageNotes)
}

func writeMetricCoverageNotes(out io.Writer, notes []string) error {
	for _, note := range notes {
		if _, err := fmt.Fprintln(out, note); err != nil {
			return err
		}
	}
	return nil
}

func metricCoverageDetail(q contract.Query, coverage []contract.Interval) string {
	if len(coverage) == 0 {
		return "Coverage unknown"
	}
	gridEnd := q.End - (q.End-q.Start)%q.Step
	var gaps []string
	addGap := func(start, end int64) {
		if start < end {
			from := time.Unix(start, 0).UTC().Format(time.RFC3339)
			to := time.Unix(end, 0).UTC().Format(time.RFC3339)
			gaps = append(gaps, fmt.Sprintf("[%s, %s)", from, to))
		}
	}
	end := q.Start
	for _, interval := range coverage {
		addGap(end, interval.Start)
		end = interval.End
	}
	addGap(end, gridEnd)
	if len(gaps) == 0 {
		return ""
	}
	return "Unconfirmed intervals (UTC) " + strings.Join(gaps, ", ")
}
