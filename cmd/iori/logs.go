// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

type logOptions struct {
	query    ioriclient.LogQuery
	source   string
	database string
	follow   bool
}

func parseLogsCommand(args []string, profile string) (command, error) {
	cmd := command{name: "logs"}
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" ||
		(len(args) == 2 && args[0] == "env" && (args[1] == "--help" || args[1] == "-h")) {
		return cmd, flag.ErrHelp
	}

	flags := newCommandFlags("logs")
	flags.StringVar(&cmd.profile, "profile", profile, "Iori profile")
	selection := args[0]
	flagArgs := args[1:]
	envID, shortForm := strings.CutPrefix(selection, "env/")
	if selection == "env" {
		if len(flagArgs) == 0 || strings.HasPrefix(flagArgs[0], "-") {
			return cmd, flags.argumentError("logs env requires an environment ID or an exact name in the selected application")
		}
		envID, shortForm = flagArgs[0], true
		flagArgs = flagArgs[1:]
	}
	defaultOutput := "json"
	switch {
	case shortForm:
		cmd.envID = envID
		flags.StringVar(&cmd.logs.source, "source", "app", "source of the log events")
		flags.BoolVar(&cmd.logs.follow, "follow", false, "follow new log events")
		flags.BoolVar(&cmd.logs.follow, "f", false, "follow new log events")
		defaultOutput = "text"
	case validLogSource(selection):
		cmd.logs.source = selection
		singleStringFlag(flags, "env", &cmd.envID)
	default:
		return cmd, errors.New("use iori logs env ID, iori logs env/ID or iori logs app|ingress|build|db --env ID")
	}
	flags.StringVar(&cmd.output, "output", defaultOutput, "output format")
	flags.StringVar(&cmd.output, "o", defaultOutput, "output format")
	var start, end string
	flags.StringVar(&start, "start", "", "start of the log window in Unix seconds")
	flags.StringVar(&end, "end", "", "end of the log window in Unix seconds")
	since := flags.Duration("since", 5*time.Minute, "look back from the current time")
	flags.IntVar(&cmd.logs.query.Limit, "limit", ioriclient.MaxLogEvents, "maximum number of log events")
	if shortForm || cmd.logs.source == "db" {
		singleStringFlag(flags, "database", &cmd.logs.database)
	}
	if err := flags.parse(flagArgs); err != nil {
		return cmd, err
	}
	formats := []string{"json"}
	if shortForm {
		formats = append(formats, "text")
	}
	if err := flags.validateOutput(cmd.output, formats...); err != nil {
		return cmd, err
	}
	if !shortForm {
		cmd.envID = resourceArgument("env", cmd.envID)
	}
	if cmd.envID == "" {
		return cmd, flags.argumentError("missing required flag --env")
	}
	if !validEnvironmentSelection(cmd.envID) {
		return cmd, errors.New("invalid Iori environment ID or name")
	}
	if !validLogSource(cmd.logs.source) {
		return cmd, errors.New("Iori logs source must be app, ingress, build or db")
	}
	if cmd.logs.source == "db" && !validOrderArgument(cmd.logs.database) {
		return cmd, errors.New("Iori database logs require --database REQUEST_ID or --database database/SOURCE_ID from iori get databases --env ENV_ID")
	}

	var explicitBounds, explicitSince, explicitDatabase bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "start", "end":
			explicitBounds = true
		case "since":
			explicitSince = true
		case "database":
			explicitDatabase = true
		}
	})
	if explicitDatabase && cmd.logs.source != "db" {
		return cmd, errors.New("--database is only available for Iori database logs")
	}
	if cmd.logs.follow && (explicitBounds || cmd.output != "text") {
		return cmd, errors.New("--follow uses text output and a moving window. Use --since to select the initial lookback")
	}
	switch {
	case explicitBounds && explicitSince:
		return cmd, errors.New("choose --since or both --start and --end")
	case explicitBounds:
		cmd.logs.query.Start = unixLogSecond(start)
		cmd.logs.query.End = unixLogSecond(end)
	case *since <= 0 || *since > ioriclient.MaxLogWindow:
		return cmd, errors.New("Iori log lookback must be positive and at most 15m")
	default:
		cmd.logs.query.End = time.Now().Unix()
		seconds := (*since + time.Second - 1) / time.Second
		cmd.logs.query.Start = cmd.logs.query.End - int64(seconds)
	}
	if !cmd.logs.query.Valid() {
		return cmd, errors.New("Iori logs require an increasing interval of at most 15m and a limit from 1 to 100")
	}
	return cmd, nil
}

func validLogSource(source string) bool {
	switch source {
	case "app", "ingress", "build", "db":
		return true
	default:
		return false
	}
}

func unixLogSecond(raw string) int64 {
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || strconv.FormatInt(seconds, 10) != raw {
		return 0
	}
	return seconds
}

func runLogs(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	mode := singleExchange
	typedDatabase := strings.HasPrefix(cmd.logs.database, "database/")
	if typedDatabase || cmd.logs.follow {
		mode = boundReads
	}
	ctx, session, scope, code := openResourceSession(ctx, cmd.profile, mode, validContextName(cmd.envID), stderr)
	if code != 0 {
		return code
	}
	client := session.client
	defer client.CloseIdleConnections()
	if validContextName(cmd.envID) {
		id, meta, err := resolveContextEnvironment(ctx, client, scope, cmd.envID)
		if err != nil {
			return reportContextNameError(stderr, meta, err)
		}
		cmd.envID = id
	}

	// Resolve the typed reference once under the same user's bound session.
	// Poll only the selected environment and the resulting request ID.
	if typedDatabase {
		view, receipt, readErr := client.GetEnvironment(ctx, cmd.envID)
		if readErr != nil {
			writeRequestError(stderr, receipt, readErr)
			return ioriclient.ExitCode(readErr)
		}
		order, lookupErr := selectedDatabaseOrder(view, cmd.envID, cmd.logs.database)
		if lookupErr != nil {
			fmt.Fprintln(stderr, lookupErr)
			if errors.Is(lookupErr, errDatabaseOrderNotFound) {
				return 5
			}
			return 1
		}
		cmd.logs.database = order.RequestID
	}
	if cmd.logs.follow {
		read := func(ctx context.Context, query ioriclient.LogQuery) (any, ioriclient.ResponseMeta, error) {
			return cmd.logs.read(ctx, client, cmd.envID, query)
		}
		if input, ok := ctx.Value(adminLogFollowKey{}).(*adminLogFollowInput); ok {
			return input.follow(ctx, cmd.logs.query, read, stdout, stderr)
		}
		return runLogFollow(ctx, cmd.logs.query, read, stdout, stderr)
	}
	result, meta, err := cmd.logs.read(ctx, client, cmd.envID, cmd.logs.query)
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	if cmd.output == "text" {
		err = writeLogText(stdout, stderr, result)
	} else {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	return 0
}

func (o logOptions) read(ctx context.Context, client *ioriclient.Client, envID string, query ioriclient.LogQuery) (any, ioriclient.ResponseMeta, error) {
	switch o.source {
	case "ingress":
		return client.ReadIngressLogs(ctx, envID, query)
	case "build":
		return client.ReadBuildLogs(ctx, envID, query)
	case "app":
		return client.ReadApplicationLogs(ctx, envID, query)
	case "db":
		return client.ReadDatabaseLogs(ctx, envID, o.database, query)
	default:
		return nil, ioriclient.ResponseMeta{}, errors.New("unsupported Iori log source")
	}
}

type logTextLine struct {
	at   time.Time
	text string
}

func logTextLines(result any) ([]logTextLine, int, error) {
	// Quote remote strings so each event occupies one terminal line, even when
	// the payload contains newlines, terminal controls, or Unicode formatting characters.
	switch page := result.(type) {
	case *ioriclient.LogPage[ioriclient.IngressLogEvent]:
		lines := make([]logTextLine, 0, len(page.Events))
		for _, event := range page.Events {
			at := event.Timestamp.UTC()
			line := fmt.Sprintf("%s method=%q status=%d duration=%dms received=%dB sent=%dB\n",
				at.Format(time.RFC3339Nano), event.Method, event.Status, event.DurationMS, event.BytesReceived, event.BytesSent)
			lines = append(lines, logTextLine{at: at, text: line})
		}
		return lines, page.Limit, nil
	case *ioriclient.LogPage[ioriclient.WorkloadLogEvent]:
		lines := make([]logTextLine, 0, len(page.Events))
		for _, event := range page.Events {
			at := event.Timestamp.UTC()
			line := fmt.Sprintf("%s pod=%q container=%q stream=%q %q\n",
				at.Format(time.RFC3339Nano), event.PodName, event.Container, event.Stream, event.Message)
			lines = append(lines, logTextLine{at: at, text: line})
		}
		return lines, page.Limit, nil
	default:
		return nil, 0, errors.New("unsupported Iori log response")
	}
}

func writeLogText(w, diagnostics io.Writer, result any) error {
	lines, limit, err := logTextLines(result)
	if err != nil {
		return err
	}
	for _, line := range lines {
		if _, err := io.WriteString(w, line.text); err != nil {
			return err
		}
	}
	switch {
	case len(lines) == 0:
		_, err := fmt.Fprintln(w, "No log events in the requested window.")
		return err
	case len(lines) == limit:
		_, err := fmt.Fprintf(diagnostics, "Log event limit reached (%d). Narrow the window with a shorter --since or a smaller interval between --start and --end.\n", limit)
		return err
	default:
		return nil
	}
}
