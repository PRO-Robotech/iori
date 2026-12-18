// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestNativeRegistrationResumesLostKanameAndIoriReplies(t *testing.T) {
	ctx := t.Context()
	dir := protectedFixtureDir(t)
	path := filepath.Join(dir, "intent.json")
	reserveID, appID, envID := ids.NewID("ior"), ids.NewID("ior"), ids.NewID("ior")
	appVersion := time.Date(2026, 12, 15, 11, 12, 13, 123456000, time.UTC)
	envVersion := appVersion.Add(time.Microsecond)
	const appConfirm = "/iori/v1/applications/" + reservationApp + ":confirmRegistration"
	const envConfirm = "/iori/v1/environments/" + reservationEnv + ":confirmRegistration"
	const privateReply = "private-response-content"
	var appAttempts, envAttempts atomic.Int32
	var reservations, envFailureStatus atomic.Int32
	var firstKeys sync.Map
	fixture := configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /iori/v1/applications", "GET /operations/" + reserveID:
			if r.Method == http.MethodPost && reservations.Add(1) != 1 {
				t.Error("confirmation recovery repeated the reservation")
			}
			fmt.Fprint(w, reservationOperation("app", reserveID, reservationProject, reservationApp, "fixture-user"))
		case "POST " + appConfirm, "POST " + envConfirm:
			raw, err := os.ReadFile(path)
			var record cliintent.Record
			if err != nil || json.Unmarshal(raw, &record) != nil || record.Receipt == nil || record.NativeRegistration == nil {
				t.Error("confirmation preceded the durable reservation")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			stage, version, confirmed := cliintent.NativeApplication, "2026-12-15T11:12:13.123456Z", appID
			if r.URL.Path == envConfirm {
				stage, version, confirmed = cliintent.NativeEnvironment, "2026-12-15T11:12:13.123457Z", envID
			}
			key, err := record.NativeRegistrationKey(stage)
			if err != nil || key != r.Header.Get("Idempotency-Key") {
				t.Error("confirmation lacks its durable idempotency key")
			}
			if first, _ := firstKeys.LoadOrStore(stage, key); first != key {
				t.Error("resumed confirmation changed its idempotency key")
			}
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != `{"kanameSourceVersion":"`+version+`"}` {
				t.Error("confirmation changed the Kaname version")
			}
			if stage == cliintent.NativeApplication && appAttempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprint(w, privateReply)
				return
			}
			if stage == cliintent.NativeEnvironment {
				switch envAttempts.Add(1) {
				case 1:
					panic(http.ErrAbortHandler)
				case 2:
					w.Header().Set("Content-Length", "128")
					fmt.Fprint(w, privateReply)
					return
				}
				switch envFailureStatus.Load() {
				case http.StatusOK:
					fmt.Fprint(w, privateReply)
					return
				case http.StatusForbidden:
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprintf(w, `{"code":7,"message":%q,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"FORBIDDEN_ACTION","domain":"iori.kacho.cloud"}]}`, privateReply)
					return
				case http.StatusConflict:
					w.WriteHeader(http.StatusConflict)
					fmt.Fprintf(w, `{"code":10,"message":%q,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"IDEMPOTENCY_CONFLICT","domain":"iori.kacho.cloud"}]}`, privateReply)
					return
				}
			}
			reply := nativeConfirmationOperation(confirmed, stage == cliintent.NativeEnvironment)
			fmt.Fprint(w, reply)
		default:
			t.Error("unexpected Iori request")
			w.WriteHeader(http.StatusNotFound)
		}
	})
	session, _, err := profileClient(ctx, "fixture", boundWithRegistration)
	if err != nil {
		t.Fatal(err)
	}
	defer session.client.CloseIdleConnections()
	var registers int
	session.nativeRegistration = &nativeRegistrationDriver{
		pin: cliintent.NativeRegistrationPin{Origin: "https://kaname.invalid", ClientID: "kaname-fixture-cli"},
		registerChild: func(_ context.Context, _ ioriclient.NativeRegistrationWrite, subject string) (time.Time, ioriclient.ResponseMeta, error) {
			registers++
			if subject != "user:fixture-user" {
				t.Error("Kaname registration changed the original user")
			}
			if registers == 1 {
				return time.Time{}, ioriclient.ResponseMeta{Failure: ioriclient.ResponseTransportFailure}, ioriclient.ErrAmbiguous
			}
			if registers == 2 {
				return time.Time{}, ioriclient.ResponseMeta{HTTPStatus: http.StatusInternalServerError}, ioriclient.ErrAmbiguous
			}
			if registers == 3 {
				return appVersion, ioriclient.ResponseMeta{}, nil
			}
			return envVersion, ioriclient.ResponseMeta{}, nil
		},
	}
	write, err := ioriclient.PrepareReservation(ioriclient.ReservationInput{ProjectID: reservationProject})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := parseCommand([]string{"app", "create", "--project", reservationProject, "--intent-file", path, "--reserve-only"})
	if err != nil || !cmd.reserveOnly {
		t.Fatalf("could not select reserve-only: %v", err)
	}
	cmd.reservation = write
	result, err := reserve(ctx, session, cmd, io.Discard)
	if err != nil || result.operation.GetId() != reserveID || registers != 0 || appAttempts.Load() != 0 {
		t.Fatalf("reserve-only did not return the reservation before registration: %v", err)
	}
	resumeFailure := func(wantCode int, wantDiagnostic string) {
		t.Helper()
		var diagnostics bytes.Buffer
		result, err := resume(ctx, session, path, false, &diagnostics)
		if mutationExitCode(err) != wantCode || result.operation != nil ||
			diagnostics.String() != wantDiagnostic+"\n" {
			t.Fatalf("unexpected failed resume: %v, diagnostics %q", err, diagnostics.String())
		}
		if strings.Contains(err.Error(), privateReply) {
			t.Fatal("failed resume exposed the response body")
		}
	}
	resumeFailure(10, "Iori registration stage=application phase=register-transport http=0 retry=true")
	if registers != 1 || appAttempts.Load() != 0 {
		t.Fatal("unconfirmed Kaname attempt progressed or repeated the registration")
	}
	resumeFailure(10, "Iori registration stage=application phase=register-response http=500 retry=true")
	if registers != 2 || appAttempts.Load() != 0 {
		t.Fatal("ambiguous Kaname answer advanced an unconfirmed registration")
	}
	resumeFailure(10, "Iori registration stage=application phase=confirm-response http=503 retry=true")
	if registers != 3 || appAttempts.Load() != 1 || envAttempts.Load() != 0 {
		t.Fatal("unconfirmed Iori application confirmation progressed or repeated the attempt")
	}
	resumeFailure(10, "Iori registration stage=environment phase=confirm-transport http=0 retry=true")
	if registers != 4 || appAttempts.Load() != 2 || envAttempts.Load() != 1 {
		t.Fatal("transport failure repeated a prior registration or confirmation")
	}
	resumeFailure(10, "Iori registration stage=environment phase=confirm-body http=200 retry=true")
	if registers != 4 || appAttempts.Load() != 2 || envAttempts.Load() != 2 {
		t.Fatal("interrupted response body repeated a prior registration or confirmation")
	}
	result, err = resume(ctx, session, path, false, io.Discard)
	if err != nil || result.operation.GetId() != envID || registers != 4 || appAttempts.Load() != 2 || envAttempts.Load() != 3 {
		t.Fatalf("resume did not confirm the initial environment: %v", err)
	}
	for _, tc := range []struct{ status, code int }{
		{http.StatusOK, 10}, {http.StatusForbidden, 4}, {http.StatusConflict, 6},
	} {
		envFailureStatus.Store(int32(tc.status))
		before := envAttempts.Load()
		resumeFailure(tc.code, fmt.Sprintf("Iori registration stage=environment phase=confirm-response http=%d retry=false", tc.status))
		if registers != 4 || appAttempts.Load() != 2 || envAttempts.Load() != before+1 {
			t.Fatalf("HTTP %d repeated a request or bypassed the current response", tc.status)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), fixture.token) {
		t.Fatal("intent did not keep credentials out of the saved registration")
	}
}

func nativeConfirmationOperation(operationID string, environment bool) string {
	const at = "2026-11-28T00:00:00Z"
	address := fmt.Sprintf(`{"accountId":"account","projectId":%q,"applicationId":%q`, reservationProject, reservationApp)
	if environment {
		address += fmt.Sprintf(`,"environmentId":%q`, reservationEnv)
	}
	return fmt.Sprintf(`{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"createdBy":"fixture-user","principalType":"user","principalId":"fixture-user","response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.RegistrationReceipt","committedAt":%q,"address":%s},"result":"confirmed"}}`,
		operationID, at, at, at, address)
}

func TestRetryChildRegistrationRequiresTemporaryAmbiguity(t *testing.T) {
	for _, meta := range []ioriclient.ResponseMeta{
		{HTTPStatus: http.StatusOK}, {HTTPStatus: http.StatusConflict}, {HTTPStatus: http.StatusForbidden},
		{HTTPStatus: http.StatusTooManyRequests}, {HTTPStatus: http.StatusInternalServerError, RetryAfter: time.Second},
		{HTTPStatus: http.StatusBadGateway, Failure: ioriclient.ResponseBodyFailure},
	} {
		if retryChildRegistration(meta, ioriclient.ErrAmbiguous) {
			t.Fatalf("unclassified failure marked retryable: %+v", meta)
		}
	}
	for _, status := range []int{500, 502, 503, 504} {
		if !retryChildRegistration(ioriclient.ResponseMeta{HTTPStatus: status}, ioriclient.ErrAmbiguous) {
			t.Fatalf("explicit replay unavailable after HTTP %d", status)
		}
	}
}
