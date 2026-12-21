// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/wirejson"
)

func TestLogsFollowMergesScopedPagesAndCancelsRequest(t *testing.T) {
	const sharedMessage = "first\nline\x1b[31m"
	event := func(at int64, message string) ioriclient.WorkloadLogEvent {
		return ioriclient.WorkloadLogEvent{Timestamp: time.Unix(at, 123).UTC(), PodName: "worker", Container: "processor", Stream: "stdout", Message: message}
	}
	var calls atomic.Int32
	var firstEnd atomic.Int64
	pending, canceled := make(chan struct{}), make(chan struct{})
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != logEnvPath+"applicationLogs" ||
			!strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.Header.Get(wirejson.VaultAuthorizationHeader) != "" {
			t.Error("follow request did not use the normal environment logs route and credentials")
		}
		q := r.URL.Query()
		start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
		end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
		limit, _ := strconv.Atoi(q.Get("limit"))
		page := ioriclient.LogPage[ioriclient.WorkloadLogEvent]{LogQuery: ioriclient.LogQuery{Start: start, End: end, Limit: limit}}
		if !page.LogQuery.Valid() || limit != 100 {
			t.Error("follow request did not use a bounded log window")
		}
		switch calls.Add(1) {
		case 1:
			firstEnd.Store(end)
			shared := event(end-1, sharedMessage)
			page.Events = []ioriclient.WorkloadLogEvent{shared, shared}
		case 2:
			if start > firstEnd.Load()-2 || end <= firstEnd.Load() {
				t.Error("second log request did not overlap the first and advance its end")
			}
			shared := event(firstEnd.Load()-1, sharedMessage)
			page.Events = []ioriclient.WorkloadLogEvent{event(end-1, "new"), shared, event(firstEnd.Load()-2, "late"), shared}
		case 3:
			close(pending)
			<-r.Context().Done()
			close(canceled)
			return
		default:
			t.Error("unexpected follow request")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(page)
	}))

	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	var out, diagnostics bytes.Buffer
	exited := make(chan int, 1)
	go func() {
		exited <- run(ctx, []string{"logs", "env/" + logEnvironment, "-f", "--since", "10s"}, &out, &diagnostics)
	}()
	select {
	case <-pending:
		cancel()
	case code := <-exited:
		t.Fatalf("follow exited before polling: %d, stdout %q, stderr %q", code, &out, &diagnostics)
	case <-ctx.Done():
		t.Fatal("follow did not reach the cancellable request")
	}
	if code := <-exited; code != 130 {
		t.Fatalf("canceled follow exited %d, diagnostics %q", code, &diagnostics)
	}
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("server did not observe cancellation of the in-flight request")
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 4 || !strings.HasSuffix(lines[0], `"first\nline\x1b[31m"`) || lines[1] != lines[0] ||
		!strings.HasSuffix(lines[2], `"late"`) || !strings.HasSuffix(lines[3], `"new"`) || bytes.Contains(out.Bytes(), []byte{0x1b}) {
		t.Fatalf("unexpected merged follow output: %q", &out)
	}
	if diagnostics.String() != "Following Iori logs. Press Ctrl-C to stop.\n" || calls.Load() != 3 {
		t.Fatalf("unexpected follow diagnostics or requests: %q, %d", &diagnostics, calls.Load())
	}
}

func TestLogsFollowDoesNotPrintBeforeAuthorization(t *testing.T) {
	const requestID = "12345678-1234-4321-8123-123456789abc"
	const untrusted = "untrusted-error-detail"
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != logEnvPath+"ingressLogs" {
			t.Error("follow ignored the log source")
		}
		w.Header().Set("X-Request-Id", requestID)
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `{"code":7,"message":%q,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":%q,"reason":"FORBIDDEN_ACTION","metadata":{"nextAction":%q}}]}`,
			untrusted, apierror.Domain, untrusted)
	}))
	var out, diagnostics bytes.Buffer
	code := run(t.Context(), []string{"logs", "env", logEnvironment, "--source", "ingress", "--follow"}, &out, &diagnostics)
	if code != 4 || out.Len() != 0 || strings.Contains(diagnostics.String(), "Following") ||
		strings.Contains(diagnostics.String(), untrusted) || !strings.Contains(diagnostics.String(), requestID) {
		t.Fatalf("unexpected follow refusal: %d, stdout %q, stderr %q", code, &out, &diagnostics)
	}
}

func TestLogsFollowWindowStaysBoundedAcrossClockChanges(t *testing.T) {
	windows := logFollowWindows{initialStart: 180, liveEnd: 200, limit: 10, wide: true}
	ticks := make(chan time.Time, 4)
	ticks <- time.Unix(190, 0)
	ticks <- time.Unix(200, 0)
	ticks <- time.Unix(3000, 0)
	ticks <- time.Unix(3002, 0)
	for _, want := range []ioriclient.LogQuery{
		{Start: 180, End: 1080, Limit: 10},
		{Start: 960, End: 1860, Limit: 10},
	} {
		got, err := windows.next(t.Context(), ticks)
		if err != nil || got != want || !got.Valid() {
			t.Fatalf("next log window = %+v, %v; want %+v", got, err, want)
		}
	}
}

func TestLogsFollowReplaysDelayedJobStartupOnce(t *testing.T) {
	steps := []logFollowStep{
		{1000, 850, 1000},
		{1002, 880, 1002},
		{1032, 882, 1032},
		{1062, 912, 1062},
		{1092, 942, 1092},
		{1094, 972, 1094},
	}
	events := []scheduledFollowEvent{
		{849, 849, "before selected history"},
		{999, 999, "same"},
		{999, 999, "same"},
		{1001, 1092, "job startup"},
		{1091, 1091, "fresh"},
	}
	diagnostics := checkScheduledLogFollow(t, 10, steps, events, "same", "same", "job startup", "fresh")
	if diagnostics != "" {
		t.Fatalf("unexpected diagnostics: %q", diagnostics)
	}
}

func TestLogsFollowSeparatesFreshAndReplayWindowsAtTheLimit(t *testing.T) {
	steps := []logFollowStep{
		{1000, 880, 1000},
		{1002, 1000, 1002},
		{1004, 882, 912},
		{1006, 1002, 1006},
		{1008, 916, 946},
		{1010, 1006, 1010},
		{1012, 950, 980},
		{1014, 1010, 1014},
		{1016, 984, 1014},
		{1018, 894, 1018},
	}
	events := []scheduledFollowEvent{
		{885, 885, "older"},
		{911, 1004, "job startup"},
		{960, 960, "earlier"},
		{980, 980, "same"},
		{980, 980, "same"},
		{1001, 1001, "fresh first"},
		{1004, 1004, "fresh second"},
	}
	// Both the old event and the delayed startup are below the newest-first
	// cutoff in a wide page. The replay reads them and the fresh reads keep moving.
	diagnostics := checkScheduledLogFollow(t, 3, steps, events,
		"earlier", "same", "same", "fresh first", "older", "job startup", "fresh second")
	if !strings.Contains(diagnostics, "Log event limit reached (3) in [880, 1000). Some events may be missing.") ||
		!strings.Contains(diagnostics, "Log event limit reached (3) in [894, 1018). Some events may be missing.") {
		t.Fatalf("missing full-page diagnostics: %q", diagnostics)
	}
}

func TestLogsFollowReplayKeepsShortInitialLookback(t *testing.T) {
	steps := []logFollowStep{
		{1000, 990, 1000},
		{1002, 1000, 1002},
		{1004, 990, 1002},
		{1006, 990, 1006},
	}
	events := []scheduledFollowEvent{
		{989, 989, "before selected history"},
		{992, 992, "first"},
		{999, 999, "second"},
		{1005, 1005, "fresh"},
	}
	checkScheduledLogFollow(t, 2, steps, events, "first", "second", "fresh")
}

type logFollowStep struct {
	tick, start, end int64
}

type scheduledFollowEvent struct {
	timestamp, available int64
	message              string
}

func checkScheduledLogFollow(t *testing.T, limit int, steps []logFollowStep, events []scheduledFollowEvent, wantMessages ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ticks := make(chan time.Time, len(steps))
	for _, step := range steps[1:] {
		ticks <- time.Unix(step.tick, 0)
	}
	ticks <- time.Unix(steps[len(steps)-1].tick+2, 0)

	var out, diagnostics bytes.Buffer
	calls := 0
	read := func(_ context.Context, query ioriclient.LogQuery) (any, ioriclient.ResponseMeta, error) {
		if calls == len(steps) {
			cancel()
			return nil, ioriclient.ResponseMeta{}, ctx.Err()
		}
		step := steps[calls]
		calls++
		want := ioriclient.LogQuery{Start: step.start, End: step.end, Limit: limit}
		if query != want || !query.Valid() {
			t.Fatalf("request %d = %+v; want %+v", calls, query, want)
		}
		page := &ioriclient.LogPage[ioriclient.WorkloadLogEvent]{LogQuery: query}
		for _, event := range events {
			if event.available <= step.tick && query.Start <= event.timestamp && event.timestamp < query.End {
				page.Events = append(page.Events, ioriclient.WorkloadLogEvent{
					Timestamp: time.Unix(event.timestamp, 123), PodName: "worker", Container: "processor", Stream: "stdout", Message: event.message,
				})
			}
		}
		slices.SortStableFunc(page.Events, func(a, b ioriclient.WorkloadLogEvent) int { return b.Timestamp.Compare(a.Timestamp) })
		page.Events = page.Events[:min(len(page.Events), query.Limit)]
		return page, ioriclient.ResponseMeta{}, nil
	}
	first := steps[0]
	initial := ioriclient.LogQuery{Start: first.start, End: first.end, Limit: limit}
	if code := followLogPagesOnTicks(ctx, ticks, initial, read, &out, &diagnostics, ""); code != 130 || calls != len(steps) || ctx.Err() != context.Canceled {
		t.Fatalf("follow exited %d after %d requests, stdout %q, stderr %q", code, calls, &out, &diagnostics)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != len(wantMessages) {
		t.Fatalf("follow stdout = %q; want messages %q", &out, wantMessages)
	}
	for i, message := range wantMessages {
		if !strings.HasSuffix(lines[i], " "+strconv.Quote(message)) {
			t.Fatalf("output line %d = %q; want message %q", i+1, lines[i], message)
		}
	}
	return diagnostics.String()
}

func TestLogsFollowReportsFullPageWithoutClaimingCompleteness(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	query := ioriclient.LogQuery{Start: 100, End: 110, Limit: 1}
	read := func(context.Context, ioriclient.LogQuery) (any, ioriclient.ResponseMeta, error) {
		page := &ioriclient.LogPage[ioriclient.WorkloadLogEvent]{
			LogQuery: query,
			Events: []ioriclient.WorkloadLogEvent{{
				Timestamp: time.Unix(101, 0), PodName: "worker", Container: "processor", Stream: "stdout", Message: "ready",
			}},
		}
		return page, ioriclient.ResponseMeta{}, nil
	}
	var out bytes.Buffer
	diagnostics := followLimitOutput{cancel: cancel}
	code := runLogFollow(ctx, query, read, &out, &diagnostics)
	if code != 130 || !strings.Contains(out.String(), `"ready"`) ||
		!strings.Contains(diagnostics.String(), "Log event limit reached (1) in [100, 110). Some events may be missing.") {
		t.Fatalf("unexpected bounded follow output: %d, stdout %q, stderr %q", code, &out, &diagnostics)
	}
}

type followLimitOutput struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (out *followLimitOutput) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("Log event limit reached")) {
		out.cancel()
	}
	return out.Buffer.Write(p)
}
