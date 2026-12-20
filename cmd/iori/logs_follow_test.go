// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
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
	last := ioriclient.LogQuery{Start: 180, End: 200, Limit: 10}
	ticks := make(chan time.Time, 3)
	ticks <- time.Unix(190, 0)
	ticks <- time.Unix(200, 0)
	ticks <- time.Unix(3000, 0)
	got, err := nextLogFollowWindow(t.Context(), ticks, 180, last)
	want := ioriclient.LogQuery{Start: 180, End: 1080, Limit: 10}
	if err != nil || got != want || !got.Valid() {
		t.Fatalf("next log window = %+v, %v; want %+v", got, err, want)
	}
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
