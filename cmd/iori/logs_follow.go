// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	logFollowPoll    = 2 * time.Second
	logFollowOverlap = 30 * time.Second
)

type logPageReader func(context.Context, ioriclient.LogQuery) (any, ioriclient.ResponseMeta, error)

func runLogFollow(ctx context.Context, initial ioriclient.LogQuery, read logPageReader, stdout, stderr io.Writer) int {
	return followLogPages(ctx, initial, read, stdout, stderr, "Following Iori logs. Press Ctrl-C to stop.")
}

func followLogPages(ctx context.Context, initial ioriclient.LogQuery, read logPageReader, stdout, stderr io.Writer, startedMessage string) int {
	ticker := time.NewTicker(logFollowPoll)
	defer ticker.Stop()

	seen := make(seenLogLines)
	started, atLimit := false, false
	query := initial
	for ctx.Err() == nil {
		result, meta, err := read(ctx, query)
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			writeRequestError(stderr, meta, err)
			return ioriclient.ExitCode(err)
		}
		lines, limit, err := logTextLines(result)
		if err != nil || seen.write(stdout, lines) != nil {
			fmt.Fprintln(stderr, "cannot write the Iori response")
			return 1
		}
		if !started {
			if startedMessage != "" {
				fmt.Fprintln(stderr, startedMessage)
			}
			started = true
		}
		full := len(lines) == limit
		if full && !atLimit {
			fmt.Fprintf(stderr, "Log event limit reached (%d) in [%d, %d). Some events may be missing. Use smaller windows with --start and --end to inspect the interval.\n",
				limit, query.Start, query.End)
		}
		atLimit = full

		query, err = nextLogFollowWindow(ctx, ticker.C, initial.Start, query)
		if err != nil {
			return ioriclient.ExitCode(err)
		}
		seen.discardBefore(query.Start)
	}
	return ioriclient.ExitCode(ctx.Err())
}

func nextLogFollowWindow(ctx context.Context, ticks <-chan time.Time, initialStart int64, last ioriclient.LogQuery) (ioriclient.LogQuery, error) {
	for {
		select {
		case <-ctx.Done():
			return ioriclient.LogQuery{}, ctx.Err()
		case tick := <-ticks:
			if tick.Unix() <= last.End {
				continue
			}
			start := max(initialStart, last.End-int64(logFollowOverlap/time.Second))
			end := min(tick.Unix(), start+int64(ioriclient.MaxLogWindow/time.Second))
			return ioriclient.LogQuery{Start: start, End: end, Limit: last.Limit}, nil
		}
	}
}

type logLineID struct {
	second int64
	digest [sha256.Size]byte
}

type seenLogLines map[logLineID]int

func (seen seenLogLines) write(out io.Writer, lines []logTextLine) error {
	slices.SortStableFunc(lines, func(a, b logTextLine) int { return a.at.Compare(b.at) })
	// A page can contain multiple legitimate copies of one projected event.
	// Remember the number printed across overlapping reads, without retaining messages.
	occurrences := make(map[logLineID]int, len(lines))
	for _, line := range lines {
		id := logLineID{second: line.at.Unix(), digest: sha256.Sum256([]byte(line.text))}
		occurrences[id]++
		if occurrences[id] <= seen[id] {
			continue
		}
		if _, err := io.WriteString(out, line.text); err != nil {
			return err
		}
		seen[id] = occurrences[id]
	}
	return nil
}

func (seen seenLogLines) discardBefore(second int64) {
	for id := range seen {
		if id.second < second {
			delete(seen, id)
		}
	}
}
