// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/replaceoperation"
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
	var announced atomic.Value
	fixture := configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET " + envPath:
			fmt.Fprintf(w, `{"environment":{"id":%q,%s,"registration":"confirmed"},`+
				`"specState":"absent","writePrecondition":%q}`, envID, address, cas)
		case "POST " + envPath + ":replaceSpec":
			posts.Add(1)
			key := r.Header.Get("Idempotency-Key")
			candidate := replaceoperation.ID(envID, "user:fixture-user", privateAccount, key)
			announced.Store(candidate)
			if log.reported.Load() || candidate == "" || candidate == operationID ||
				!strings.Contains(log.String(), "operation get --id "+candidate) || strings.Contains(log.String(), key) {
				t.Error("the write must follow the candidate notice and precede the verified receipt notice")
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
		{"no wait", interactive, resume, true, 0},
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
				candidate := announced.Load().(string)
				if strings.Contains(out.String(), candidate) || strings.Contains(diag, "Iori accepted operation "+candidate) {
					t.Fatal("CLI confirmed its predicted ID in place of the verified server receipt")
				}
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

func TestDeployFirstResponseLostRecoverWithoutIntent(t *testing.T) {
	const envID = "ien-0123456789abcdefg"
	const envPath = "/iori/v1/environments/" + envID
	const account = "acc00000000000000001"
	const cas = "private-write-precondition"
	dir := protectedFixtureDir(t)
	spec := filepath.Join(dir, "worker.json")
	intent := filepath.Join(dir, "deploy.intent.json")
	preconditionFile := filepath.Join(dir, "precondition.json")
	writeFixture(t, spec, []byte(`{"schemaVersion":"1","components":[{"componentId":"worker","kind":"worker"}]}`))
	var diag revisionWaitLog
	var id, key atomic.Value
	var mutations, reads atomic.Int32
	var committed atomic.Bool
	fixture := configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == envPath+":replaceSpec":
			mutations.Add(1)
			writeKey := r.Header.Get("Idempotency-Key")
			candidate := replaceoperation.ID(envID, "user:fixture-user", account, writeKey)
			if candidate == "" || !strings.Contains(diag.String(), "operation get --id "+candidate) || strings.Contains(diag.String(), "Iori accepted") {
				t.Error("the operation ID was missing or misreported before the write")
			}
			id.Store(candidate)
			key.Store(writeKey)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error("cannot simulate a lost response")
				return
			}
			_ = conn.Close()
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/operations/"):
			if candidate, ok := id.Load().(string); !ok || r.URL.Path != "/operations/"+candidate {
				t.Error("unexpected operation ID")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			reads.Add(1)
			if r.Header.Get("Idempotency-Key") != "" {
				t.Error("the operation read carried write credentials")
			}
			if !committed.Load() {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"code":5,"message":"target not found","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo",`+
					`"reason":"TARGET_NOT_FOUND","domain":"iori.kacho.cloud"}]}`)
				return
			}
			fmt.Fprintf(w, `{"id":%q,"done":true,"createdAt":"2026-11-28T00:00:00Z","modifiedAt":"2026-11-28T00:00:00Z",`+
				`"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt","committedAt":"2026-11-28T00:00:00Z",`+
				`"address":{"accountId":%q,"projectId":"project","environmentId":%q,"applicationId":"iap-0123456789abcdefg"},`+
				`"revision":"7","result":"saved"}}`, id.Load(), account, envID)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	profiles := filepath.Join(dir, "iori", "profiles")
	if err := os.Rename(filepath.Join(profiles, "fixture.json"), filepath.Join(profiles, "default.json")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IORI_PROFILE", "default")
	profile, err := loadProfile(filepath.Join(profiles, "default.json"))
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, preconditionFile, fmt.Appendf(nil, `{"apiOrigin":%q,"accountId":%q,"environmentId":%q,"writePrecondition":%q}`, profile.APIURL, account, envID, cas))
	ctx := context.WithValue(t.Context(), reservationGuidanceKey{}, true)
	initial := context.WithValue(ctx, adminTunnelWorkspaceKey{}, dir)
	var out bytes.Buffer
	if code := runAttachedAdminCommand(initial, []string{"deploy", "--env", envID, "--spec", spec, "--intent-file", intent,
		"--write-precondition-file", preconditionFile}, &out, &diag); code != 10 || out.Len() != 0 || mutations.Load() != 1 {
		t.Fatalf("lost response returned exit %d, stdout %q, stderr %q", code, &out, &diag)
	}
	if !strings.Contains(diag.String(), "outcome unknown") || strings.Contains(diag.String(), key.Load().(string)) ||
		strings.Contains(diag.String(), cas) || strings.Contains(diag.String(), fixture.token) {
		t.Fatal("candidate notice missed the ambiguous result or disclosed private data")
	}
	if err := os.Remove(intent); err != nil {
		t.Fatal(err)
	}
	fresh := context.WithValue(ctx, adminTunnelWorkspaceKey{}, protectedFixtureDir(t))
	lookup := []string{"operation", "get", "--id", id.Load().(string), "-o", "json"}
	if code := runAttachedAdminCommand(fresh, lookup, &out, &diag); code != 5 || out.Len() != 0 {
		t.Fatalf("an in-flight operation was reported as a result: exit %d, output %q", code, &out)
	}
	committed.Store(true)
	if code := runAttachedAdminCommand(fresh, lookup, &out, &diag); code != 0 || !strings.Contains(out.String(), `"revision":"7"`) ||
		!strings.Contains(out.String(), id.Load().(string)) || mutations.Load() != 1 || reads.Load() != 2 {
		t.Fatalf("read did not recover the exact revision: exit %d, output %q", code, &out)
	}
}

func TestSpecWriteCredentialKeepsVerifiedAccountAndOAuthClient(t *testing.T) {
	actor := cliintent.Actor{SubjectID: "user:writer", ClientID: "original-client"}
	credential := ioriclient.Credential{SubjectID: actor.SubjectID, ClientID: actor.ClientID, ActiveAccount: "account"}
	read := actorProvider(func(context.Context) (ioriclient.Credential, error) { return credential, nil }, actor)
	ctx := context.WithValue(t.Context(), specMutationAccountKey{}, credential.ActiveAccount)
	if _, err := read(ctx); err != nil {
		t.Fatal(err)
	}
	credential.ActiveAccount = "other-account"
	if _, err := read(ctx); !errors.Is(err, cliintent.ErrIdentityMismatch) {
		t.Fatalf("a changed active account was accepted: %v", err)
	}
	credential.ActiveAccount = "account"
	credential.ClientID = "other-client"
	if _, err := read(ctx); !errors.Is(err, cliintent.ErrIdentityMismatch) {
		t.Fatalf("a changed OAuth client was accepted: %v", err)
	}
}

type revisionWaitLog struct {
	mu       sync.Mutex
	buffer   bytes.Buffer
	commands []byte
	reported atomic.Bool
}

func (log *revisionWaitLog) Write(p []byte) (int, error) {
	log.mu.Lock()
	defer log.mu.Unlock()
	if len(log.commands) != 0 && bytes.Contains(p, log.commands) {
		log.reported.Store(true)
	}
	return log.buffer.Write(p)
}

func (log *revisionWaitLog) String() string {
	log.mu.Lock()
	defer log.mu.Unlock()
	return log.buffer.String()
}

func (log *revisionWaitLog) Reset() {
	log.mu.Lock()
	defer log.mu.Unlock()
	log.buffer.Reset()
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
		reportRevisionReceiptGuidance(interactive, &diag, tc.operation, tc.env, tc.revision)
		if diag.Len() != 0 {
			t.Errorf("invalid recovery target produced diagnostics %q", &diag)
		}
	}
}
