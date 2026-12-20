// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
)

func TestEnvironmentDeletionCLI(t *testing.T) {
	const env = "env/" + reservationEnv
	deleteArgs := []string{"delete", env, "--app", "app/" + reservationApp, "--if-revision", "0", "--confirm", env}
	const deletePath = "/iori/v1/environments/" + reservationEnv + "?applicationId=" + reservationApp + "&expectedRevision=0"
	operation := ids.NewID("ior")
	var attempts atomic.Int32
	configureVaultWriteCLI(t, protectedFixtureDir(t), func(w http.ResponseWriter, r *http.Request) {
		const instant = "2026-12-20T00:00:00Z"
		reply := fmt.Sprintf(`{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":"fixture-user",`+
			`"principalType":"user","principalId":"fixture-user","response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.EnvironmentDeletionReceipt",`+
			`"committedAt":%q,"result":"discarded","environment":{"accountId":"account","projectId":%q,"applicationId":%q,"environmentId":%q}}}`,
			operation, instant, instant, instant, reservationProject, reservationApp, reservationEnv)
		if r.URL.RequestURI() == "/operations/"+operation && r.Method == http.MethodGet {
			_, _ = fmt.Fprint(w, reply)
			return
		}
		if r.Method != http.MethodDelete || r.URL.RequestURI() != deletePath || r.ContentLength != 0 ||
			len(r.Header.Values("Idempotency-Key")) != 1 || len(r.Header.Get("Idempotency-Key")) < 16 ||
			r.Header.Get("X-Iori-Vault-Authorization") != "" || r.Header.Get("X-Iori-Registration-Authorization") != "" {
			t.Error("unexpected deletion request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch attempts.Add(1) {
		case 1:
			// A successful HTTP status with a receipt for a different ID
			// cannot establish the outcome for the requested reservation.
			reply = strings.ReplaceAll(reply, reservationEnv, "ien-0123456789abcdefh")
		case 3:
			w.WriteHeader(http.StatusConflict)
			reply = `{"code":10,"message":"server free text","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",` +
				`"domain":"iori.kacho.cloud","reason":"ENVIRONMENT_NOT_DRAFT","metadata":{"nextAction":"reread_target","retryable":"false"}}]}`
		}
		_, _ = fmt.Fprint(w, reply)
	})

	assertCommand := func(code int, args ...string) (string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if got := run(t.Context(), args, &stdout, &stderr); got != code {
			t.Fatalf("exit = %d, want %d, stdout = %s, stderr = %s", got, code, &stdout, &stderr)
		}
		return stdout.String(), stderr.String()
	}
	for _, args := range [][]string{
		deleteArgs[:len(deleteArgs)-2],
		{"delete", env, "--app", reservationApp, "--if-revision", "1", "--confirm", env},
		{"delete", "app/" + reservationApp, "--app", reservationApp, "--if-revision", "0", "--confirm", env},
	} {
		assertCommand(2, args...)
	}
	if attempts.Load() != 0 {
		t.Fatal("invalid delete command made a request")
	}
	out, diagnostic := assertCommand(10, deleteArgs...)
	if out != "" || !strings.Contains(diagnostic, "same application and environment IDs") {
		t.Fatal("unverified deletion result lacked an exact retry instruction")
	}
	out, diagnostic = assertCommand(0, deleteArgs...)
	if !strings.Contains(out, env+" deleted") || !strings.Contains(out, operation) || diagnostic != "" {
		t.Fatalf("verified deletion was not reported: %q / %q", out, diagnostic)
	}
	out, diagnostic = assertCommand(6, append(slices.Clone(deleteArgs), "-o", "json")...)
	if out != "" || !strings.Contains(diagnostic, "ENVIRONMENT_NOT_DRAFT") || strings.Contains(diagnostic, "server free text") {
		t.Fatalf("unsafe conflict output: %q / %q", out, diagnostic)
	}
	out, diagnostic = assertCommand(0, "operation", "get", "--id", operation, "-o", "table")
	if !strings.Contains(out, "delete_environment_reservation") || !strings.Contains(out, env) || diagnostic != "" {
		t.Fatalf("operation get could not display the deletion: %q / %q", out, diagnostic)
	}
	var help, stderr bytes.Buffer
	if code := showHelp([]string{"delete"}, attachedConsoleHelp, &help, &stderr); code != 0 ||
		!strings.Contains(help.String(), "delete env/ENV_ID") || !strings.Contains(help.String(), "--if-revision 0") {
		t.Fatalf("console help did not show deletion: %q / %q", help.String(), stderr.String())
	}
}
