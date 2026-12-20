// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	describeTestPath     = "/iori/v1/environments/" + getTestEnv
	describeTestRevision = "9007199254740993"
	describeTestEndpoint = "https://prod.example.test:8443/health"
	describeTestTime     = "2026-12-18T12:00:00Z"
	describeTestDigest   = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func TestDescribeEnvironmentProjection(t *testing.T) {
	for _, format := range []string{"table", "json"} {
		t.Run(format, func(t *testing.T) {
			environment := describeTestEnvironment("present", "prod")
			status := describeTestReady(describeTestEndpoint)
			out, diagnostics, code := describeTestRun(t, format, environment, status, http.StatusOK)
			if code != 0 || diagnostics != "" {
				t.Fatalf("describe returned %d, %q", code, diagnostics)
			}
			for _, value := range []string{getTestEnv, getTestApp, describeTestRevision, describeTestEndpoint, "ready", "site"} {
				if !strings.Contains(out, value) {
					t.Errorf("missing %q in %s", value, out)
				}
			}
			for _, value := range []string{
				"private-", "PRIVATE_ENV", "specDigest", "writePrecondition", "expectedImageDigest",
				describeTestDigest, "lastObservation", "lastVerified", "reportOperationId", "diagnostics",
			} {
				if strings.Contains(out+diagnostics, value) {
					t.Errorf("describe exposed %q", value)
				}
			}
			if format == "json" {
				var got environmentDescription
				if err := json.Unmarshal([]byte(out), &got); err != nil || got.Revision != 9007199254740993 ||
					got.Revision != got.DesiredRevision || got.NextAction != "none" || got.SpecState != "present" ||
					len(got.Components) != 1 || got.Components[0].VerifiedEndpoint != describeTestEndpoint {
					t.Fatalf("invalid description %q, %v", out, err)
				}
			}
		})
	}
}

func TestDescribeEnvironmentUnavailableOrChanged(t *testing.T) {
	superseded := fmt.Sprintf(`{"address":%s,"revision":%q,"desiredRevision":"9007199254740994","evaluatedAt":%q,
		"state":"superseded","result":"superseded","nextAction":"inspect_desired_revision","pendingRouteRetirements":0,"diagnostics":[]}`,
		promotionTestAddress(getTestEnv), describeTestRevision, describeTestTime)
	forbidden := `{"code":7,"message":"private-remote-diagnostic","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION","metadata":{"nextAction":"request_access","retryable":"false"}}]}`
	ready := describeTestReady(describeTestEndpoint)
	partial := strings.Replace(describeTestReady("https://prod.example.test/private-stale"),
		`"state":"ready","result":"ready","nextAction":"none"`, `"state":"partial","result":"wait","nextAction":"wait"`, 1)
	for _, tc := range []struct {
		name, specState, environmentName, status, want string
		httpStatus, exit                               int
	}{
		{"pending", "", "prod", "", "resume_registration", 0, 0},
		{"absent", "absent", "prod", "", "deploy", 0, 0},
		{"desired moved", "present", "prod", superseded, "9007199254740994", http.StatusOK, 0},
		{"partial with components", "present", "prod", partial, `"components":[{"id":"site","kind":"web","state":"ready"}]`, http.StatusOK, 0},
		{"status forbidden", "present", "prod", forbidden, "FORBIDDEN_ACTION", http.StatusForbidden, 4},
		{"another parent", "present", "prod", strings.Replace(ready, `"projectId":"project"`, `"projectId":"another-project"`, 1), "does not match", http.StatusOK, 1},
		{"wrong revision", "present", "prod", strings.ReplaceAll(ready, describeTestRevision, "5"), "invalid Iori revision status", http.StatusOK, 1},
		{"invalid name", "", "private-name\n\u202e", "", "invalid Iori environment name", 0, 1},
		{"invalid component", "present", "prod", strings.ReplaceAll(ready, `"site"`, `"private-\n\u202e"`), "inconsistent revision status", http.StatusOK, 1},
		{"endpoint credentials", "present", "prod", describeTestReady("https://private-user:private-password@prod.example.test/"), "inconsistent revision status", http.StatusOK, 1},
		{"endpoint query", "present", "prod", describeTestReady("https://prod.example.test/?token=private-secret"), "inconsistent revision status", http.StatusOK, 1},
		{"endpoint control", "present", "prod", describeTestReady("https://prod.example.test/private-%0A"), "invalid Iori verified endpoint", http.StatusOK, 1},
		{"endpoint changed", "present", "prod", strings.Replace(ready, describeTestEndpoint, "https://changed.example.test/", 1), "verified endpoints do not match", http.StatusOK, 1},
		{"missing image proof", "present", "prod", strings.ReplaceAll(ready, "observedImages", "missingImages"), "invalid Iori revision status", http.StatusOK, 1},
		{"incorrect image proof", "present", "prod", strings.Replace(ready, `"imageDigest":"`+describeTestDigest, `"imageDigest":"sha256:`+strings.Repeat("b", 64), 1), "inconsistent revision status", http.StatusOK, 1},
		{"expired proof", "present", "prod", strings.Replace(ready, "12:02:00Z", "12:00:00Z", 1), "snapshot expired", http.StatusOK, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, diagnostics, code := describeTestRun(t, "json", describeTestEnvironment(tc.specState, tc.environmentName), tc.status, tc.httpStatus)
			if code != tc.exit || strings.Contains(out+diagnostics, "private-") {
				t.Fatalf("unexpected result %d, %q, %q", code, out, diagnostics)
			}
			if code != 0 {
				if out != "" || !strings.Contains(diagnostics, tc.want) {
					t.Fatalf("invalid response %q, %q", out, diagnostics)
				}
			} else if diagnostics != "" || !strings.Contains(out, tc.want) {
				t.Fatalf("invalid response %q, %q", out, diagnostics)
			}
			if tc.status == "" && (strings.Contains(out, `"revision"`) || strings.Contains(out, `"components"`)) {
				t.Fatalf("description invented deployment status: %s", out)
			}
		})
	}
}

func TestDescribeEnvironmentSafeDiagnostics(t *testing.T) {
	const image = `{"code":"IMAGE_UNAVAILABLE","componentId":"site","stage":"resolve_artifact","source":"registry","nextAction":"contact_registry_owner"}`
	const binding = `{"code":"BINDING_NOT_AVAILABLE","componentId":"site","stage":"resolve_binding","source":"binding_provider","nextAction":"contact_binding_owner","binding":{"kind":"secret","slot":"private-slot"}}`
	const unknown = `{"code":"private-diagnostic","componentId":"private-component","stage":"private-stage","source":"private-source","nextAction":"private-action"}`
	const unavailableComponent = `{"code":"JOB_OUTCOME_UNKNOWN","componentId":"private-component","stage":"verify_job","source":"job_ledger","nextAction":"investigate_job_outcome"}`
	const recordedOutcome = `"recordedOutcome":{"result":"attempt_failed","assignmentGeneration":"2","reportOperationId":"ior00000000000000001","observedAt":"` + describeTestTime + `"},`
	const status = `{"address":%s,"revision":%q,"desiredRevision":%q,"evaluatedAt":%q,
		"state":"needs_intervention","result":"attempt_failed","nextAction":"contact_dependency_owner","pendingRouteRetirements":0,
		"lastObservation":{"assignmentGeneration":"2","specRevision":%q,"observedAt":%q,"receivedAt":%q,
		"reportOperationId":"ior00000000000000001","reportRequestId":"7da47b89-bd70-40a5-bb62-e33eaa37807a",
		"components":[{"componentId":"site","kind":"web","state":"failed"}]},` + recordedOutcome + `"diagnostics":[%s]}`

	environment := describeTestEnvironment("present", "prod")
	statusWithDiagnostics := fmt.Sprintf(status, promotionTestAddress(getTestEnv), describeTestRevision, describeTestRevision,
		describeTestTime, describeTestRevision, describeTestTime, describeTestTime, strings.Join([]string{image, binding, unknown, unavailableComponent, image}, ","))
	out, stderr, exit := describeTestRun(t, "table", environment, statusWithDiagnostics, http.StatusOK)
	if exit != 0 || stderr != "" || strings.Contains(out, "private-") || strings.Count(out, "IMAGE_UNAVAILABLE") != 1 {
		t.Fatalf("invalid failure description with code %d\n%s\n%s", exit, out, stderr)
	}
	for _, want := range []string{"needs_intervention", "IMAGE_UNAVAILABLE (site)", "registry owner", "BINDING_NOT_AVAILABLE (site)",
		"binding owner", "JOB_OUTCOME_UNKNOWN", "before starting a new run", "iori status --env " + getTestEnv + " --revision " + describeTestRevision + " --profile fixture"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}

	jsonOut, stderr, exit := describeTestRun(t, "json", environment, statusWithDiagnostics, http.StatusOK)
	statusWithoutDiagnostics := fmt.Sprintf(status, promotionTestAddress(getTestEnv), describeTestRevision, describeTestRevision,
		describeTestTime, describeTestRevision, describeTestTime, describeTestTime, "")
	previousJSON, previousStderr, previousExit := describeTestRun(t, "json", environment, statusWithoutDiagnostics, http.StatusOK)
	if exit != 0 || previousExit != 0 || stderr != "" || previousStderr != "" || jsonOut != previousJSON || strings.Contains(jsonOut, "diagnostics") {
		t.Fatalf("diagnostics changed JSON output with codes %d and %d\n%s\n%s", exit, previousExit, jsonOut, previousJSON)
	}
}

func TestDescribeDiagnosticChecksAreDirectlyReusable(t *testing.T) {
	for _, profile := range []string{"default", "qa"} {
		d := environmentDescription{
			Environment: describedEnvironment{ID: getTestEnv},
			SpecState:   "present", Revision: 7, DesiredRevision: 7, Result: "attempt_failed",
		}
		for _, code := range []string{"PROBE_FAILED", "IMAGE_UNAVAILABLE", "JOB_FAILED", "ROUTE_UNVERIFIED", "UNVERIFIED_FENCE", "BINDING_NOT_AVAILABLE", "JOB_OUTCOME_UNKNOWN"} {
			d.diagnostics = append(d.diagnostics, describedDiagnostic{code: code, guidance: describeDiagnosticGuidance(code)})
		}
		checks := d.diagnosticChecks()
		if len(checks) != 6 {
			t.Fatalf("unexpected read-only checks %v", checks)
		}
		var out bytes.Buffer
		if err := d.write(&out, "table", profile); err != nil {
			t.Fatal(err)
		}
		if profile == "default" && strings.Contains(out.String(), "--profile") {
			t.Fatal("redundant profile in console")
		}
		for _, check := range checks {
			want := "iori " + check
			if profile != "default" {
				want += " --profile " + profile
			}
			if strings.Count(out.String(), want+"\n") != 1 {
				t.Fatalf("check %q was missing or repeated in %s", want, out.String())
			}
			args := strings.Fields(want)[1:]
			cmd, err := parseCommand(args)
			if err != nil || cmd.profile != profile {
				t.Fatalf("invalid check %q, %v", want, err)
			}
			if args[0] != "get" && args[0] != "logs" && (args[0] != "spec" || args[1] != "export") {
				t.Fatalf("unexpected action %q", args)
			}
			if !strings.Contains(check, "env/"+getTestEnv) {
				t.Fatal("unscoped diagnostic")
			}
		}
		d.SpecState = "restricted"
		if strings.Contains(strings.Join(d.diagnosticChecks(), " "), "spec export") {
			t.Fatal("suggested restricted spec")
		}
		d.Result = "ready"
		if len(d.diagnosticChecks()) != 0 {
			t.Fatal("ready environment has failure hints")
		}
	}
}

func TestDescribeEnvironmentStatusHintWithoutKnownDiagnostics(t *testing.T) {
	const newerRevision = "9007199254740994"
	status := fmt.Sprintf(`{"address":%s,"revision":%q,"desiredRevision":%q,"evaluatedAt":%q,
		"state":"superseded","result":"superseded","nextAction":"inspect_desired_revision","pendingRouteRetirements":0,
		"diagnostics":[{"code":"private-diagnostic"}]}`, promotionTestAddress(getTestEnv), describeTestRevision, newerRevision, describeTestTime)
	out, stderr, exit := describeTestRun(t, "table", describeTestEnvironment("present", "prod"), status, http.StatusOK)
	if exit != 0 || stderr != "" || strings.Contains(out, "private-") || strings.Contains(out, "Last reported diagnostics") ||
		!strings.Contains(out, "iori status --env "+getTestEnv+" --revision "+describeTestRevision+" --profile fixture") {
		t.Fatalf("invalid superseded description with code %d\n%s\n%s", exit, out, stderr)
	}
}

func describeTestEnvironment(specState, name string) string {
	const env = `"environment":{"id":%q,"name":%q,"registration":%q,"accountId":"account",
		"projectId":"project","applicationId":%q,"createdAt":%q}`
	if specState == "" {
		return "{" + fmt.Sprintf(env, getTestEnv, name, "pending", getTestApp, describeTestTime) + "}"
	}
	view := "{" + fmt.Sprintf(env, getTestEnv, name, "confirmed", getTestApp, describeTestTime) +
		fmt.Sprintf(`,"specState":%q,"writePrecondition":"private-write-precondition"`, specState)
	if specState == "present" {
		view += fmt.Sprintf(`,"current":{"revision":%q,"createdAt":%q,"specDigest":%q,"normalizationVersion":"1",
			"spec":{"schemaVersion":"1","components":[{"componentId":"private-spec-component",
			"args":{"values":["private-arg-value"]},"bindings":[{"kind":"secret","envName":"PRIVATE_ENV",
			"key":"private-key-name","ref":{"id":"private-secret-id","version":"1"}}]}]}}`,
			describeTestRevision, describeTestTime, describeTestDigest)
	}
	return view + "}"
}

func describeTestReady(endpoint string) string {
	observation := fmt.Sprintf(`{"assignmentGeneration":"2","specRevision":%q,"observedAt":%q,
		"receivedAt":%q,"reportOperationId":"ior00000000000000001","reportRequestId":"7da47b89-bd70-40a5-bb62-e33eaa37807a","readyComponents":["site"],
		"components":[{"componentId":"site","kind":"web","state":"ready","expectedImageDigest":%q,
		"observedImages":[{"imageDigest":%q,"runtimeImageDigest":%q}],"verifiedEndpoint":%q,"route":{"state":"current","servingRevisions":[%q]}}]}`,
		describeTestRevision, describeTestTime, describeTestTime, describeTestDigest, describeTestDigest, describeTestDigest, endpoint, describeTestRevision)
	return fmt.Sprintf(`{"address":%s,"revision":%q,"desiredRevision":%q,"evaluatedAt":%q,
		"state":"ready","result":"ready","nextAction":"none","pendingRouteRetirements":0,"currentAssignmentGeneration":"2",
		"freshUntil":"2026-12-18T12:02:00Z","lastObservation":%s,"lastVerified":%s,
		"diagnostics":[{"code":"private-diagnostic","binding":{"kind":"config","slot":"private-slot"}}]}`,
		promotionTestAddress(getTestEnv), describeTestRevision, describeTestRevision, describeTestTime, observation, observation)
}

func describeTestRun(t *testing.T, format, environment, status string, httpStatus int) (string, string, int) {
	t.Helper()
	var calls atomic.Int32
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.ContentLength != 0 || r.Header.Get("X-Iori-Vault-Authorization") != "" ||
			r.Header.Get("X-Iori-Registration-Authorization") != "" {
			t.Error("describe sent an unexpected method, body or credential")
		}
		switch calls.Add(1) {
		case 1:
			if r.URL.RequestURI() == describeTestPath {
				fmt.Fprint(w, environment)
				return
			}
		case 2:
			if status != "" && r.URL.RequestURI() == describeTestPath+"/status?revision="+describeTestRevision {
				w.WriteHeader(httpStatus)
				fmt.Fprint(w, status)
				return
			}
		}
		t.Errorf("unexpected describe request %q", r.URL.RequestURI())
		w.WriteHeader(http.StatusNotFound)
	}))
	var out, diagnostics bytes.Buffer
	code := run(t.Context(), []string{"describe", "env/" + getTestEnv, "--profile", "fixture", "-o", format}, &out, &diagnostics)
	want := int32(1)
	if status != "" {
		want++
	}
	if got := calls.Load(); got != want {
		t.Errorf("describe sent %d requests, want %d", got, want)
	}
	return out.String(), diagnostics.String(), code
}

func TestDescribeAssignmentGuidanceIsReadOnly(t *testing.T) {
	for _, action := range []string{"contact_platform_operator", "deploy"} {
		d := environmentDescription{NextAction: action, Environment: describedEnvironment{ID: getTestEnv}}
		if action == "contact_platform_operator" {
			d.State = "unassigned"
		}
		hint := d.nextActionHint()
		if !strings.Contains(hint, "iori get assignment --env "+getTestEnv) || strings.Contains(hint, "env assign ") {
			t.Fatalf("missing scoped assignment check for %s: %q", action, hint)
		}
	}
}
