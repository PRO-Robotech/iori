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
	database string
}

func parseLogsCommand(cmd *command, flags *flag.FlagSet, args []string) (command, error) {
	var start, end string
	flags.StringVar(&cmd.envID, "env", "", "environment ID")
	flags.StringVar(&start, "start", "", "start of the log window in Unix seconds")
	flags.StringVar(&end, "end", "", "end of the log window in Unix seconds")
	since := flags.Duration("since", 5*time.Minute, "look back from the current time")
	flags.IntVar(&cmd.logs.query.Limit, "limit", ioriclient.MaxLogEvents, "maximum number of log events")
	if cmd.name == "logs db" {
		flags.StringVar(&cmd.logs.database, "database", "", "database name")
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return *cmd, err
	} else if err != nil || flags.NArg() != 0 || cmd.envID == "" || cmd.output != "json" {
		return *cmd, errors.New("invalid arguments for Iori logs")
	}
	if cmd.name == "logs db" && strings.TrimSpace(cmd.logs.database) == "" {
		return *cmd, errors.New("Iori database logs require --database")
	}

	var explicitBounds, explicitSince bool
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "start", "end":
			explicitBounds = true
		case "since":
			explicitSince = true
		}
	})
	switch {
	case explicitBounds && explicitSince:
		return *cmd, errors.New("choose --since or both --start and --end")
	case explicitBounds:
		cmd.logs.query.Start = unixLogSecond(start)
		cmd.logs.query.End = unixLogSecond(end)
	case *since <= 0 || *since > ioriclient.MaxLogWindow:
		return *cmd, errors.New("Iori log lookback must be positive and at most 15m")
	default:
		cmd.logs.query.End = time.Now().Unix()
		seconds := (*since + time.Second - 1) / time.Second
		cmd.logs.query.Start = cmd.logs.query.End - int64(seconds)
	}
	if !cmd.logs.query.Valid() {
		return *cmd, errors.New("Iori logs require an increasing interval of at most 15m and a limit from 1 to 100")
	}
	return *cmd, nil
}

func unixLogSecond(raw string) int64 {
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || strconv.FormatInt(seconds, 10) != raw {
		return 0
	}
	return seconds
}

func runLogs(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	session, code, err := profileClient(ctx, cmd.profile, singleExchange)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	client := session.client
	defer client.CloseIdleConnections()

	var result any
	var meta ioriclient.ResponseMeta
	switch cmd.name {
	case "logs ingress":
		result, meta, err = client.ReadIngressLogs(ctx, cmd.envID, cmd.logs.query)
	case "logs build":
		result, meta, err = client.ReadBuildLogs(ctx, cmd.envID, cmd.logs.query)
	case "logs app":
		result, meta, err = client.ReadApplicationLogs(ctx, cmd.envID, cmd.logs.query)
	case "logs db":
		result, meta, err = client.ReadDatabaseLogs(ctx, cmd.envID, cmd.logs.database, cmd.logs.query)
	}
	if err != nil {
		writeRequestError(stderr, meta, err)
		return ioriclient.ExitCode(err)
	}
	if err := json.NewEncoder(stdout).Encode(result); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori response")
		return 1
	}
	return 0
}
