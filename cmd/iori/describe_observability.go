// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	describeLogLimit   = 20
	describeMetricStep = 15
)

type describeObservationWindow struct {
	enabled bool
	query   ioriclient.LogQuery
}

func parseDescribeObservationWindow(since, start, end string) (describeObservationWindow, error) {
	now := time.Now()
	query := ioriclient.LogQuery{Limit: describeLogLimit, End: now.Unix()}
	if start != "" || end != "" {
		if since != "" || start == "" || end == "" {
			return describeObservationWindow{}, errors.New("choose --since or both --start and --end")
		}
		query.Start, query.End = describeObservationSecond(start), describeObservationSecond(end)
	} else {
		if since == "" {
			since = "5m"
		}
		duration, err := time.ParseDuration(since)
		if err != nil || duration%time.Second != 0 || duration < 15*time.Second || duration > ioriclient.MaxLogWindow {
			return describeObservationWindow{}, errors.New("choose a whole-second --since from 15s to 15m")
		}
		query.Start = query.End - int64(duration/time.Second)
	}
	metric := describeMetricQuery(query, contract.RequestRate)
	if !query.Valid() || !metric.Valid(now) || metric.End-metric.Start < metric.Step {
		return describeObservationWindow{}, errors.New("choose a window from 15s to 15m within the last seven days using Unix seconds or RFC3339 timestamps")
	}
	return describeObservationWindow{enabled: true, query: query}, nil
}

func describeObservationSecond(s string) int64 {
	if n := unixLogSecond(s); n != 0 {
		return n
	}
	instant, err := time.Parse(time.RFC3339, s)
	if err != nil || instant.Nanosecond() != 0 {
		return 0
	}
	return instant.Unix()
}

func describeMetricQuery(window ioriclient.LogQuery, metric string) contract.Query {
	return contract.Query{Metric: metric, Start: window.Start, End: window.End, Step: describeMetricStep}
}

type describeObservationFailure struct {
	State      string `json:"state"`
	ExitCode   int    `json:"exitCode,omitempty"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
	Reason     string `json:"reason,omitempty"`
	RequestID  string `json:"requestId,omitempty"`
}

func describeObservationError(meta ioriclient.ResponseMeta, err error) describeObservationFailure {
	failure := describeObservationFailure{State: "unavailable", ExitCode: ioriclient.ExitCode(err),
		HTTPStatus: meta.HTTPStatus, RequestID: meta.RequestID}
	var api *ioriclient.APIError
	if errors.As(err, &api) {
		failure.Reason = api.Reason
	}
	switch {
	case failure.ExitCode == 3:
		failure.State = "authentication_required"
	case failure.ExitCode == 4:
		failure.State = "forbidden"
	case failure.ExitCode == 5:
		failure.State = "not_found"
	case failure.HTTPStatus == http.StatusTooManyRequests:
		failure.State = "rate_limited"
	case failure.HTTPStatus == http.StatusOK:
		failure.State = "invalid_response"
	}
	return failure
}

func (f describeObservationFailure) detail() string {
	var parts []string
	if f.HTTPStatus > 0 {
		parts = append(parts, "HTTP "+strconv.Itoa(f.HTTPStatus))
	}
	if f.Reason != "" {
		parts = append(parts, f.Reason)
	}
	if f.RequestID != "" {
		parts = append(parts, "request "+f.RequestID)
	}
	return strings.Join(parts, " ")
}

type describeObservationSource struct {
	Source string `json:"source"`
	describeObservationFailure
	Count    *int                `json:"count,omitempty"`
	Latest   string              `json:"latest,omitempty"`
	Rate     *float64            `json:"ratePerSecond,omitempty"`
	Coverage []contract.Interval `json:"coverage,omitempty"`
	Limit    int                 `json:"limit,omitempty"`
	Command  string              `json:"command"`
}

type describeObservability struct {
	Start       int64                       `json:"start"`
	End         int64                       `json:"end"`
	MetricsStep int64                       `json:"metricsStep"`
	State       string                      `json:"state"`
	Sources     []describeObservationSource `json:"sources"`
}

func collectDescribeObservability(ctx context.Context, client *ioriclient.Client, env describedEnvironment,
	window ioriclient.LogQuery, profile string,
) (*describeObservability, error) {
	report := &describeObservability{Start: window.Start, End: window.End, MetricsStep: describeMetricStep,
		State: "collected", Sources: []describeObservationSource{}}
	if env.Registration != "confirmed" {
		report.State = "registration_pending"
		return report, nil
	}
	profileArg := ""
	if profile != "default" {
		profileArg = " --profile " + profile
	}
	commandBounds := fmt.Sprintf("--start %d --end %d", window.Start, window.End)
	target := "env/" + env.ID
	for _, source := range []string{"app", "build", "ingress"} {
		row := describeObservationSource{Source: source + " logs", Limit: window.Limit,
			Command: fmt.Sprintf("iori logs %s --source %s %s --limit %d%s", target, source, commandBounds, window.Limit, profileArg)}
		result, meta, err := (logOptions{source: source}).read(ctx, client, env.ID, window)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			row.describeObservationFailure = describeObservationError(meta, err)
		} else {
			row.recordLogs(result)
			row.RequestID = meta.RequestID
		}
		report.Sources = append(report.Sources, row)
	}
	for _, metric := range []string{contract.RequestRate, contract.HTTP5xxRate} {
		row := describeObservationSource{Source: metric,
			Command: fmt.Sprintf("iori top %s %s --step %ds -o wide%s", target, commandBounds, describeMetricStep, profileArg)}
		series, meta, err := client.ReadApplicationMetrics(ctx, env.ID, describeMetricQuery(window, metric))
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			row.describeObservationFailure = describeObservationError(meta, err)
		} else {
			n := len(series.Samples)
			row.Count, row.State = &n, "empty"
			row.Coverage = series.Coverage
			row.RequestID = meta.RequestID
			if n != 0 {
				sample := series.Samples[n-1]
				row.State = "available"
				row.Latest = time.Unix(sample.Timestamp, 0).UTC().Format(time.RFC3339)
				row.Rate = &sample.Value
			}
		}
		report.Sources = append(report.Sources, row)
	}
	return report, nil
}

func (row *describeObservationSource) recordLogs(result any) {
	// The summary needs timestamps and counts. Avoid formatting or printing
	// the log payload, Pod name or container data.
	var latest time.Time
	var count int
	switch page := result.(type) {
	case *ioriclient.LogPage[ioriclient.IngressLogEvent]:
		count = len(page.Events)
		for _, event := range page.Events {
			if event.Timestamp.After(latest) {
				latest = event.Timestamp
			}
		}
	case *ioriclient.LogPage[ioriclient.WorkloadLogEvent]:
		count = len(page.Events)
		for _, event := range page.Events {
			if event.Timestamp.After(latest) {
				latest = event.Timestamp
			}
		}
	default:
		row.State = "invalid_response"
		return
	}
	row.Count = &count
	switch {
	case count == 0:
		row.State = "empty"
	case count == row.Limit:
		row.State = "limit_reached"
	default:
		row.State = "available"
	}
	if !latest.IsZero() {
		row.Latest = latest.UTC().Format(time.RFC3339Nano)
	}
}

func (report describeObservability) write(out io.Writer) error {
	if report.State == "registration_pending" {
		_, err := fmt.Fprintln(out, "\nComplete environment registration to read observability sources.")
		return err
	}
	start := time.Unix(report.Start, 0).UTC().Format(time.RFC3339)
	end := time.Unix(report.End, 0).UTC().Format(time.RFC3339)
	if _, err := fmt.Fprintf(out, "\nObservability from %s to %s\n", start, end); err != nil {
		return err
	}
	table := resourceTable{header: []string{"SOURCE", "STATE", "RETURNED", "LATEST (UTC)", "RATE/S", "DETAIL"}}
	for _, row := range report.Sources {
		count, rate := "", ""
		if row.Count != nil {
			count = strconv.Itoa(*row.Count)
		}
		if row.Rate != nil {
			rate = strconv.FormatFloat(*row.Rate, 'g', 6, 64)
		}
		detail := row.detail()
		if row.Count != nil && (row.Source == contract.RequestRate || row.Source == contract.HTTP5xxRate) {
			q := contract.Query{Start: report.Start, End: report.End, Step: report.MetricsStep}
			if coverage := metricCoverageDetail(q, row.Coverage); coverage != "" {
				detail = strings.TrimSpace(detail + " " + coverage)
			}
		}
		table.add(row.Source, row.State, count, row.Latest, rate, detail)
	}
	if err := table.write(out, "table"); err != nil {
		return err
	}
	seen := make(map[string]bool)
	if _, err := fmt.Fprintln(out, "\nRepeat this window"); err != nil {
		return err
	}
	for _, row := range report.Sources {
		if !seen[row.Command] {
			seen[row.Command] = true
			if _, err := fmt.Fprintln(out, "  "+row.Command); err != nil {
				return err
			}
		}
	}
	return nil
}
