//go:build unix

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
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
)

func TestDescribeObservabilityArguments(t *testing.T) {
	const env = "describe env/staging "
	for _, command := range []string{
		env + "--since 5m",
		env + "--observability --since 30m",
		env + "--observability --since 14s",
		env + "--observability --start 1",
		env + "--observability --start 1 --end 2 --since 5m",
		"describe app/api --observability",
		"describe database/notes-db --env env/staging --observability",
	} {
		if _, err := parseCommand(strings.Fields(command)); err == nil {
			t.Errorf("unexpectedly accepted %q", command)
		}
	}
	cmd, err := parseCommand(strings.Fields(env + "--observability"))
	if err != nil || !cmd.observability.enabled || cmd.observability.query.End-cmd.observability.query.Start != 300 {
		t.Fatal("describe did not select the default observation window", err)
	}
}

func TestDescribeObservabilityThroughAttachedAdmin(t *testing.T) {
	f := newFirstApplyFixture(t)
	f.count["replace"] = 1
	start := time.Now().UTC().Truncate(time.Minute).Add(-3 * time.Minute)
	end := start.Add(time.Minute)
	startUnix, endUnix := strconv.FormatInt(start.Unix(), 10), strconv.FormatInt(end.Unix(), 10)
	const requestID = "7da47b89-bd70-40a5-bb62-e33eaa37807a"
	const private = "private-application-log-payload"
	scopeChanged := false
	configured, signIn := configureFirstDeploymentAdmin(t, f, func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet {
			t.Error("the observability review requested a write")
			w.WriteHeader(http.StatusBadRequest)
			return true
		}
		fail := func(httpStatus int, code codes.Code, reason string) {
			w.Header().Set("X-Request-ID", requestID)
			w.WriteHeader(httpStatus)
			err := apierror.Detail(code, reason, private, "contact_operator", false)
			_, _ = w.Write(projectGrantRecoveryJSON(t, status.Convert(err).Proto()))
		}
		validateWindow := func(field, want string) {
			query := r.URL.Query()
			if query.Get("start") != startUnix || query.Get("end") != endUnix || query.Get(field) != want {
				t.Error("observability sources used different time windows or limits")
			}
		}
		switch r.URL.Path {
		case appOnboardingTestPath:
			fmt.Fprintf(w, `{"id":%q,"accountId":%q,"projectId":%q,"name":"api","registration":"confirmed","createdAt":%q}`,
				reservationApp, adminProjectAccount, adminProjectFixtureID, firstApplyTestTime)
		case "/iori/v1/environments":
			if r.URL.Query().Get("applicationId") != reservationApp || r.URL.Query().Get("filter") != `name="staging"` {
				t.Error("describe did not resolve the exact name under the selected App")
			}
			fmt.Fprintf(w, `{"environments":[{"id":%q,"accountId":%q,"projectId":%q,"applicationId":%q,"name":"staging","registration":"confirmed","createdAt":%q}]}`,
				reservationEnv, adminProjectAccount, adminProjectFixtureID, reservationApp, firstApplyTestTime)
		case firstApplyTestPath:
			if scopeChanged && f.count["observability attempt"] == 3 {
				fmt.Fprintf(w, `{"environment":{"id":%q,"name":"staging","accountId":%q,"projectId":%q,"applicationId":%q,"registration":"confirmed","createdAt":%q},"specState":"restricted"}`,
					reservationEnv, adminProjectAccount, ids.NewID("prj"), reservationApp, firstApplyTestTime)
				return true
			}
			return false
		case firstApplyTestPath + "/status":
			fail(http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
		case firstApplyTestPath + "/applicationLogs":
			validateWindow("limit", strconv.Itoa(describeLogLimit))
			f.count["observability attempt"]++
			w.Header().Set("X-Request-ID", requestID)
			n := 1
			if f.count["observability attempt"] == 2 {
				n = describeLogLimit
			}
			events := make([]map[string]any, 0, n)
			for i := range n {
				events = append(events, map[string]any{"timestamp": start.Add(time.Duration(i+1) * time.Second),
					"podName": "notes-app", "container": "app", "stream": "stderr", "message": private + "\n"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"start": start.Unix(), "end": end.Unix(), "limit": describeLogLimit, "events": events})
		case firstApplyTestPath + "/buildLogs":
			validateWindow("limit", strconv.Itoa(describeLogLimit))
			fail(http.StatusForbidden, codes.PermissionDenied, "FORBIDDEN_ACTION")
		case firstApplyTestPath + "/ingressLogs":
			validateWindow("limit", strconv.Itoa(describeLogLimit))
			fmt.Fprintf(w, `{"start":%s,"end":%s,"limit":%d,"events":[]}`, startUnix, endUnix, describeLogLimit)
		case firstApplyTestPath + "/metrics":
			validateWindow("step", strconv.Itoa(describeMetricStep))
			switch r.URL.Query().Get("metric") {
			case contract.RequestRate:
				_ = json.NewEncoder(w).Encode(contract.Series{
					Query:    contract.Query{Metric: contract.RequestRate, Start: start.Unix(), End: end.Unix(), Step: describeMetricStep},
					Samples:  []contract.Sample{{Timestamp: end.Unix(), Value: 0}},
					Coverage: []contract.Interval{{Start: end.Unix() - describeMetricStep, End: end.Unix()}},
				})
			case contract.HTTP5xxRate:
				fail(http.StatusServiceUnavailable, codes.Unavailable, "DEPENDENCY_UNAVAILABLE")
			default:
				t.Error("unexpected HTTP signal")
				w.WriteHeader(http.StatusBadRequest)
			}
		case firstApplyTestPath + "/resources":
			fail(http.StatusNotFound, codes.NotFound, "TARGET_NOT_FOUND")
		default:
			return false
		}
		return true
	})
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	var out, diag bytes.Buffer
	confirmPrivate := func() {
		t.Helper()
		for _, secret := range []string{private, f.primary, f.registration} {
			if strings.Contains(out.String(), secret) || strings.Contains(diag.String(), secret) {
				t.Fatal("observability summary disclosed a log message, error message or credential")
			}
		}
	}
	summary := "describe env/staging --observability --start " + start.Format(time.RFC3339) + " --end " + end.Format(time.RFC3339)
	script := firstApplyScript{steps: []func() string{
		func() string {
			signIn()
			return "describe env/" + reservationEnv + "\n"
		},
		func() string {
			confirmPrivate()
			if out.Len() != 0 || !strings.Contains(diag.String(), "DEPENDENCY_UNAVAILABLE") || f.count["observability attempt"] != 0 {
				t.Fatal("ordinary describe changed its status error or queried extra sources")
			}
			diag.Reset()
			return "context use --project project/" + adminProjectFixtureID + "\n" +
				"context use --app app/" + reservationApp + "\n" + summary + " --resources -o json\n"
		},
		func() string {
			confirmPrivate()
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			var result environmentDescription
			if json.Unmarshal([]byte(lines[len(lines)-1]), &result) != nil || result.Environment.ID != reservationEnv ||
				result.StatusIssue == nil || result.StatusIssue.Reason != "DEPENDENCY_UNAVAILABLE" ||
				result.ResourceIssue == nil || result.ResourceIssue.State != "not_found" || result.Observability == nil {
				t.Fatal("describe did not preserve independent status and resources results")
			}
			view := result.Observability
			if view.Start != start.Unix() || view.End != end.Unix() || len(view.Sources) != 5 {
				t.Fatal("summary lost the shared scope and time window")
			}
			app, build, ingress, requests, errors := view.Sources[0], view.Sources[1], view.Sources[2], view.Sources[3], view.Sources[4]
			if app.Source != "app logs" || app.State != "available" || app.Count == nil || *app.Count != 1 ||
				app.Latest != start.Add(time.Second).Format(time.RFC3339Nano) || app.RequestID != requestID ||
				build.State != "forbidden" || build.Count != nil || build.RequestID != requestID ||
				ingress.State != "empty" || ingress.Count == nil || *ingress.Count != 0 ||
				requests.State != "available" || requests.Rate == nil || *requests.Rate != 0 ||
				len(requests.Coverage) != 1 || requests.Coverage[0] != (contract.Interval{Start: end.Unix() - describeMetricStep, End: end.Unix()}) ||
				errors.State != "unavailable" || errors.Rate != nil || errors.RequestID != requestID {
				t.Fatal("summary discarded one source or conflated a read error, missing sample and measured zero")
			}
			out.Reset()
			diag.Reset()
			return summary + "\n"
		},
		func() string {
			confirmPrivate()
			if !strings.Contains(out.String(), "limit_reached") || !strings.Contains(out.String(), "Repeat this window") ||
				!strings.Contains(out.String(), "Unconfirmed intervals (UTC)") ||
				!strings.Contains(out.String(), "iori logs env/"+reservationEnv+" --source ingress --start "+startUnix+" --end "+endUnix) ||
				strings.Count(out.String(), "iori top env/"+reservationEnv+" --start "+startUnix+" --end "+endUnix) != 1 {
				t.Fatal("summary lost the limit or exact repeat commands")
			}
			out.Reset()
			diag.Reset()
			f.mu.Lock()
			scopeChanged = true
			f.mu.Unlock()
			return summary + " -o json\nexit\n"
		},
	}}
	code := adminSession(ctx, root, configured, &script, &out, &diag)
	confirmPrivate()
	if code == 0 || out.Len() != 0 || !strings.Contains(diag.String(), "outside the requested name or scope") {
		t.Fatalf("describe did not refuse the changed scope, exit %d, output size %d and diagnostics %q", code, out.Len(), &diag)
	}
}
