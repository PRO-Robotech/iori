// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
)

func TestRevisionWaitReportsVerifiedReceiptBeforeStatusRead(t *testing.T) {
	const envID = "ien-0123456789abcdefg"
	const envPath = "/iori/v1/environments/" + envID
	const cas = "private-write-precondition"
	const remoteURL = "https://private.invalid/outcome?token=private"
	const privateAccount = "private-account"
	const privateProject = "private-project"
	const privateActor = "private-actor"

	dir := protectedFixtureDir(t)
	intent := filepath.Join(dir, "deploy.intent.json")
	spec := filepath.Join(dir, "worker.json")
	writeFixture(t, spec, []byte(`{"schemaVersion":"1","components":[{"componentId":"private-worker","kind":"worker"}]}`))
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, dir)
	interactive := context.WithValue(ctx, reservationGuidanceKey{}, true)
	noninteractive := context.WithValue(ctx, reservationGuidanceKey{}, false)
	operationID := ids.NewID("ior")
	operationCommand := "operation get --id " + operationID
	statusCommand := "status --env " + envID + " --revision 7"
	log := revisionWaitLog{commands: []byte("  " + operationCommand + "\n  " + statusCommand + "\n")}
	address := fmt.Sprintf(`"accountId":%q,"projectId":%q,"applicationId":"iap-0123456789abcdefg"`, privateAccount, privateProject)
	receipt := fmt.Sprintf(`{"id":%q,"done":true,"description":%q,"createdBy":%q,"createdAt":"2026-11-28T00:00:00Z",`+
		`"modifiedAt":"2026-11-28T00:00:00Z","response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt",`+
		`"committedAt":"2026-11-28T00:00:00Z","address":{%s,"environmentId":%q},"revision":"7","result":"saved"}}`,
		operationID, remoteURL, privateActor, address, envID)

	var malformed, expectNotice atomic.Bool
	var posts, receiptReads, statusReads atomic.Int32
	fixture := configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET " + envPath:
			fmt.Fprintf(w, `{"environment":{"id":%q,%s,"registration":"confirmed"},`+
				`"specState":"absent","writePrecondition":%q}`, envID, address, cas)
		case "POST " + envPath + ":replaceSpec":
			posts.Add(1)
			if log.reported.Load() || r.Header.Get("Idempotency-Key") == "" {
				t.Error("the write must precede the recovery notice and retain its idempotency key")
			}
			if malformed.Load() {
				fmt.Fprint(w, strings.Replace(receipt, operationID, remoteURL, 1))
			} else {
				fmt.Fprint(w, receipt)
			}
		case "GET /operations/" + operationID:
			receiptReads.Add(1)
			if log.reported.Load() || r.Header.Get("Idempotency-Key") != "" {
				t.Error("resume announced an operation before verifying it or attached a write key")
			}
			fmt.Fprint(w, receipt)
		case "GET " + envPath + "/status?revision=7":
			statusReads.Add(1)
			if log.reported.Load() != expectNotice.Load() || r.Header.Get("Idempotency-Key") != "" {
				t.Error("wait did not start with the expected notice or was sent as a mutation")
			}
			raw, err := os.ReadFile(intent)
			var record cliintent.Record
			if err != nil || json.Unmarshal(raw, &record) != nil || record.Receipt == nil ||
				record.Receipt.OperationID != operationID || record.Receipt.Revision != 7 {
				t.Error("wait began before the exact receipt was saved")
			}
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"code":7,"message":"private server text","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",`+
				`"reason":"FORBIDDEN_ACTION","domain":"iori.kacho.cloud"}]}`)
		default:
			t.Error("unexpected request while verifying wait guidance")
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	profiles := filepath.Join(dir, "iori", "profiles")
	if err := os.Rename(filepath.Join(profiles, "fixture.json"), filepath.Join(profiles, "default.json")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IORI_PROFILE", "default")

	var out bytes.Buffer
	var initialReceipt string
	deploy := []string{"deploy", "--env", envID, "--spec", spec, "--intent-file", intent, "--wait"}
	resume := []string{"resume", "--intent-file", intent}
	resumeWait := append(resume, "--wait")
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		args   []string
		notice bool
		exit   int
	}{
		{"deploy", interactive, deploy, true, 4},
		{"resume saved operation", interactive, resumeWait, true, 4},
		{"noninteractive wait", noninteractive, resumeWait, false, 4},
		{"no wait", interactive, resume, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			log.Reset()
			log.reported.Store(false)
			expectNotice.Store(tc.notice)
			if code := runAttachedAdminCommand(tc.ctx, tc.args, &out, &log); code != tc.exit ||
				log.reported.Load() != tc.notice || !strings.Contains(out.String(), operationID) || !strings.Contains(out.String(), `"revision":"7"`) {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, &out, log.String())
			}
			diag := log.String()
			if strings.Contains(diag, operationID) != tc.notice || strings.Contains(diag, statusCommand) != tc.notice ||
				(tc.notice && !strings.Contains(diag, fmt.Sprintf("Iori accepted operation %s for environment %s at revision 7.", operationID, envID))) {
				t.Fatalf("unexpected recovery diagnostics %q", diag)
			}
			for _, hidden := range []string{privateAccount, privateProject, privateActor, cas, remoteURL, fixture.token, "private-worker", "private server text"} {
				if strings.Contains(diag, hidden) {
					t.Error("wait diagnostics disclosed a field outside the recovery notice")
				}
			}
			if initialReceipt == "" {
				initialReceipt = out.String()
			} else if out.String() != initialReceipt {
				t.Fatal("the recovery notice changed the JSON receipt")
			}
		})
	}
	if posts.Load() != 1 || receiptReads.Load() != 3 || statusReads.Load() != 3 {
		t.Fatalf("unexpected number of requests: deploys %d, receipts %d, status reads %d", posts.Load(), receiptReads.Load(), statusReads.Load())
	}

	malformed.Store(true)
	out.Reset()
	log.Reset()
	log.reported.Store(false)
	badIntent := filepath.Join(dir, "invalid.intent.json")
	args := []string{"deploy", "--env", envID, "--spec", spec, "--intent-file", badIntent, "--wait"}
	if code := runAttachedAdminCommand(interactive, args, &out, &log); code != 10 || out.Len() != 0 || log.reported.Load() ||
		strings.Contains(log.String(), remoteURL) || strings.Contains(log.String(), "Iori accepted operation") || statusReads.Load() != 3 {
		t.Fatalf("malformed response exited %d, stdout %q, stderr %q", code, &out, log.String())
	}
}

type revisionWaitLog struct {
	bytes.Buffer
	commands []byte
	reported atomic.Bool
}

func (log *revisionWaitLog) Write(p []byte) (int, error) {
	if bytes.Contains(p, log.commands) {
		log.reported.Store(true)
	}
	return log.Buffer.Write(p)
}

func TestRevisionWaitGuidanceSuppressesInvalidTargets(t *testing.T) {
	interactive := context.WithValue(t.Context(), reservationGuidanceKey{}, true)
	operationID := ids.NewID("ior")
	const envID = "ien-0123456789abcdefg"
	for _, tc := range []struct {
		operation, env string
		revision       int64
	}{
		{"", envID, 7},
		{ids.NewID("iop"), envID, 7},
		{operationID + "\nprivate", envID, 7},
		{operationID, "", 7},
		{operationID, envID + " --watch", 7},
		{operationID, envID, 0},
		{operationID, envID, -1},
	} {
		var diag bytes.Buffer
		reportRevisionWaitGuidance(interactive, &diag, tc.operation, tc.env, tc.revision)
		if diag.Len() != 0 {
			t.Errorf("invalid recovery target produced diagnostics %q", &diag)
		}
	}
}
