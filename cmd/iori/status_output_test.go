// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const (
	statusOutputOperation = "ior00000000000000001"
	statusOutputTable     = "ENV ID                 REVISION          STATE    RESULT  REASON\n" +
		"ien-0123456789abcdefg  9007199254740993  partial  wait    PROBE_FAILED\n"
	statusOutputWide = "ENV ID                 REVISION          STATE    RESULT  REASON        DESIRED REVISION  NEXT ACTION  EVALUATED\n" +
		"ien-0123456789abcdefg  9007199254740993  partial  wait    PROBE_FAILED  9007199254740993  wait         2026-12-18T12:00:00Z\n"
)

func partialStatusOutputFixture() string {
	return fmt.Sprintf(
		`{"address":%s,"revision":%q,"desiredRevision":%q,"evaluatedAt":%q,
		"state":"partial","result":"wait","nextAction":"wait","pendingRouteRetirements":0,"diagnostics":[
		{"code":"PRIVATE_UNKNOWN\u001b[2J\n\u202e","componentId":"private-component"},
		{"code":"PROBE_FAILED","binding":{"kind":"config","slot":"private-config-slot"}}]}`,
		promotionTestAddress(getTestEnv), describeTestRevision, describeTestRevision, describeTestTime,
	)
}

func TestStatusOutputFormats(t *testing.T) {
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != describeTestPath+"/status" {
			t.Errorf("unexpected status request %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.RawQuery {
		case "revision=" + describeTestRevision:
			fmt.Fprint(w, partialStatusOutputFixture())
		case "":
			fmt.Fprintf(w, `{"address":%s,"revision":"0","desiredRevision":"0","evaluatedAt":%q,
				"state":"spec_absent","result":"wait","nextAction":"wait","pendingRouteRetirements":0,"diagnostics":[]}`,
				promotionTestAddress(getTestEnv), describeTestTime)
		default:
			t.Errorf("unexpected status query %s", r.URL.RawQuery)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	exact := "status --env " + getTestEnv + " --revision " + describeTestRevision
	plain := runStatusOutputCommand(t, exact)
	if !json.Valid([]byte(plain)) || !strings.Contains(plain, `"diagnostics":[`) ||
		!strings.Contains(plain, `"revision":"`+describeTestRevision+`"`) || strings.Contains(plain, "\x1b") {
		t.Fatalf("changed the machine status payload %q", plain)
	}
	for _, tc := range []struct{ args, want string }{
		{exact + " -o json", plain},
		{"status env/" + getTestEnv + " --revision revision/" + describeTestRevision, plain},
		{exact + " -o table", statusOutputTable},
		{exact + " --output=wide", statusOutputWide},
		{"status --env " + getTestEnv + " -o table",
			"ENV ID                 REVISION  STATE        RESULT  REASON\n" +
				"ien-0123456789abcdefg  -         spec_absent  wait    -\n"},
	} {
		if got := runStatusOutputCommand(t, tc.args); got != tc.want {
			t.Errorf("%s returned\n%q\nwant\n%q", tc.args, got, tc.want)
		}
	}
}

func TestOperationOutputFormats(t *testing.T) {
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/operations/"+statusOutputOperation {
			t.Errorf("unexpected operation request %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"description":"private-description\u001b[2J\n\u202e",
			"createdBy":"private-actor","principalId":"private-actor","principalType":"user",
			"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt",
			"committedAt":%q,"address":%s,"revision":%q,"result":"saved"}}`,
			statusOutputOperation, describeTestTime, describeTestTime, describeTestTime, promotionTestAddress(getTestEnv), describeTestRevision)
	}))
	exact := "operation get --id " + statusOutputOperation
	plain := runStatusOutputCommand(t, exact)
	var receipt struct {
		Operation struct {
			ID       string
			Response struct{ Revision string }
		}
	}
	if json.Unmarshal([]byte(plain), &receipt) != nil || receipt.Operation.ID != statusOutputOperation ||
		receipt.Operation.Response.Revision != describeTestRevision || strings.Contains(plain, "\x1b") {
		t.Fatalf("changed the machine operation payload %q", plain)
	}
	for _, tc := range []struct{ flags, want string }{
		{"-o json", plain},
		{"-o table", "OPERATION ID          STATUS     ACTION        TARGET                     REVISION\n" +
			"ior00000000000000001  succeeded  replace_spec  env/ien-0123456789abcdefg  9007199254740993\n"},
		{"--output wide",
			"OPERATION ID          STATUS     ACTION        TARGET                     REVISION          ENV ID                 RESULT  UPDATED\n" +
				"ior00000000000000001  succeeded  replace_spec  env/ien-0123456789abcdefg  9007199254740993  ien-0123456789abcdefg  saved   2026-12-18T12:00:00Z\n"},
	} {
		if got := runStatusOutputCommand(t, exact+" "+tc.flags); got != tc.want {
			t.Errorf("%s returned\n%q\nwant\n%q", tc.flags, got, tc.want)
		}
	}
}

func TestOperationTableOmitsVaultNamesAndKeys(t *testing.T) {
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		item := strings.Replace(vaultReadFixtureMetadata("secret", vaultReadTestSecret, "registered"),
			`"name":"example"`, `"name":"private-vault-name"`, 1)
		fmt.Fprintf(w, `{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":"fixture-user",
			"principalId":"fixture-user","principalType":"user","response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.VaultItemMutationReceipt",
			"committedAt":%q,"result":"updated","item":%s}}`,
			statusOutputOperation, describeTestTime, describeTestTime, describeTestTime, item)
	}))
	out := runStatusOutputCommand(t, "operation get --id "+statusOutputOperation+" -o table")
	if !strings.Contains(out, "write_vault_item  secret/"+vaultReadTestSecret+"  -\n") ||
		strings.Contains(out, "password") || strings.Contains(out, "private-vault-name") || strings.Contains(out, "fixture-user") {
		t.Fatalf("unexpected Vault receipt table %q", out)
	}
}

func TestStatusTableWatchKeepsProgressAndExitCode(t *testing.T) {
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != describeTestPath+"/status?revision="+describeTestRevision {
			t.Errorf("unexpected watch request %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, partialStatusOutputFixture())
	}))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out bytes.Buffer
	diagnostics := watchCancelOutput{cancel: cancel}
	args := strings.Fields("status --env " + getTestEnv + " --revision " + describeTestRevision + " --watch -o table")
	if code := run(ctx, args, &out, &diagnostics); code != 130 || out.String() != statusOutputTable ||
		diagnostics.String() != "Revision "+describeTestRevision+" is partial\ncontext canceled\n" {
		t.Fatalf("watch exited %d, stdout %q, stderr %q", code, &out, &diagnostics)
	}
}

func TestOperationTableKeepsPermissionError(t *testing.T) {
	configureReadCommandFixture(t, protectedFixtureDir(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"code":7,"message":"private-error\u001b[2J","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",
			"domain":"iori.kacho.cloud","reason":"FORBIDDEN_ACTION"}]}`)
	}))
	for _, options := range []string{"", " -o json", " -o table", " -o wide"} {
		var out, diag bytes.Buffer
		args := strings.Fields("operation get --id " + statusOutputOperation + options)
		if code := run(t.Context(), args, &out, &diag); code != 4 || out.Len() != 0 ||
			diag.String() != "Iori request failed (HTTP 403, FORBIDDEN_ACTION)\n" {
			t.Fatalf("operation with options %q exited %d, stdout %q, stderr %q", options, code, &out, &diag)
		}
	}
}

type watchCancelOutput struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (out *watchCancelOutput) Write(p []byte) (int, error) {
	if bytes.HasPrefix(p, []byte("Revision ")) {
		out.cancel()
	}
	return out.Buffer.Write(p)
}

func runStatusOutputCommand(t *testing.T, command string) string {
	t.Helper()
	var out, diag bytes.Buffer
	if code := run(t.Context(), strings.Fields(command), &out, &diag); code != 0 || diag.Len() != 0 {
		t.Fatalf("%s exited %d, stdout %q, stderr %q", command, code, &out, &diag)
	}
	return out.String()
}
