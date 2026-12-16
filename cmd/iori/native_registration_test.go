// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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
	var appAttempts, envAttempts atomic.Int32
	var revoked atomic.Bool
	fixture := configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /iori/v1/applications", "GET /operations/" + reserveID:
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
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != `{"kanameSourceVersion":"`+version+`"}` {
				t.Error("confirmation changed the Kaname version")
			}
			if stage == cliintent.NativeApplication && appAttempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if stage == cliintent.NativeEnvironment {
				envAttempts.Add(1)
				if revoked.Load() {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"code":7,"message":"denied","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"FORBIDDEN_ACTION","domain":"iori.kacho.cloud"}]}`)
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
	session, _, err := profileClient(ctx, "fixture", true)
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
				return time.Time{}, ioriclient.ResponseMeta{}, ioriclient.ErrAmbiguous
			}
			if registers == 2 {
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
	result, err = resume(ctx, session, path, false, io.Discard)
	if !errors.Is(err, ioriclient.ErrAmbiguous) || result.operation != nil || registers != 1 {
		t.Fatalf("unconfirmed Kaname attempt returned a result: %v", err)
	}
	result, err = resume(ctx, session, path, false, io.Discard)
	if !errors.Is(err, ioriclient.ErrAmbiguous) || result.operation != nil || registers != 2 || appAttempts.Load() != 1 {
		t.Fatalf("unconfirmed Iori attempt returned a result: %v", err)
	}
	result, err = resume(ctx, session, path, false, io.Discard)
	if err != nil || result.operation.GetId() != envID || registers != 3 || appAttempts.Load() != 2 || envAttempts.Load() != 1 {
		t.Fatalf("resume did not confirm the initial environment: %v", err)
	}
	revoked.Store(true)
	result, err = resume(ctx, session, path, false, io.Discard)
	if mutationExitCode(err) != 4 || result.operation != nil || registers != 3 || appAttempts.Load() != 2 || envAttempts.Load() != 2 {
		t.Fatalf("a recorded success bypassed revocation: %v", err)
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
