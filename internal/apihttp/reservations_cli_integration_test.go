// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/ioricred"
	"github.com/PRO-Robotech/iori/internal/service"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type reservationCLIAuthority struct {
	*reservationAuthorities
	verifier *ioricred.Verifier
}

func (a reservationCLIAuthority) Authenticate(_ context.Context, bearer string) (access.Actor, error) {
	return authenticateCLIUser(a.verifier, bearer)
}

func testW2ReservationsCLIHTTPS(
	t *testing.T, svc *service.Service, authorities *reservationAuthorities, admin *pgxpool.Pool, confirmedAppID string,
) {
	t.Helper()
	fixture := newCLIHTTPSFixture(t, "cli-reservations-fixture")
	api, err := apihttp.New(svc, reservationCLIAuthority{authorities, fixture.verifier}, true)
	if err != nil {
		t.Fatal(err)
	}
	var appPosts atomic.Int32
	fixture.serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/iori/v1/applications" || appPosts.Add(1) != 1 {
			api.ServeHTTP(w, r)
			return
		}
		reply := httptest.NewRecorder()
		api.ServeHTTP(reply, r)
		if reply.Code != http.StatusOK {
			t.Errorf("application reservation before response loss returned HTTP %d", reply.Code)
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error("could not drop the committed reservation response")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = conn.Close()
	}))
	invoke := func(expected int, args ...string) *operation.Operation {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		command := fixture.command(ctx, args...)
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		err := command.Run()
		if bytes.Contains(stdout.Bytes(), []byte(fixture.token)) || bytes.Contains(stderr.Bytes(), []byte(fixture.token)) {
			t.Fatal("CLI emitted the access token")
		}
		if command.ProcessState == nil || command.ProcessState.ExitCode() != expected {
			t.Fatalf("CLI %v expected exit %d: %v, stderr %s", args, expected, err, &stderr)
		}
		if expected != 0 {
			if stdout.Len() != 0 {
				t.Fatal("CLI returned an operation for an unconfirmed request")
			}
			return nil
		}
		var envelope struct{ Operation json.RawMessage }
		op := new(operation.Operation)
		if json.Unmarshal(stdout.Bytes(), &envelope) != nil || protojson.Unmarshal(envelope.Operation, op) != nil || !op.GetDone() {
			t.Fatal("CLI did not return a terminal reservation operation")
		}
		return op
	}

	appIntent := filepath.Join(fixture.directory, "application.json")
	invoke(10, "app", "create", "--project", fixtureProject, "--name", "cli-application", "--env-name", "cli-initial", "--intent-file", appIntent)
	var appID, firstEnvID string
	if err := admin.QueryRow(t.Context(), `SELECT a.application_id, e.environment_id
		FROM iori.applications a JOIN iori.environments e USING (account_id, project_id, application_id)
		WHERE a.account_id = $1 AND a.project_id = $2 AND a.name = 'cli-application'
		AND e.name = 'cli-initial' AND NOT a.confirmed AND NOT e.confirmed`, fixtureAccount, fixtureProject).Scan(&appID, &firstEnvID); err != nil {
		t.Fatalf("application and its named first environment were not reserved before response loss: %v", err)
	}
	op := invoke(0, "resume", "--intent-file", appIntent)
	appReceipt := new(ioriv1.ApplicationReservationReceipt)
	if op.GetResponse().UnmarshalTo(appReceipt) != nil ||
		appReceipt.GetApplication().GetApplicationId() != appID || appReceipt.GetApplication().GetProjectId() != fixtureProject ||
		appReceipt.GetInitialEnvironment().GetEnvironmentId() != firstEnvID ||
		!proto.Equal(op, invoke(0, "resume", "--intent-file", appIntent)) || appPosts.Load() != 2 {
		t.Fatal("CLI did not recover the original application reservation")
	}
	var receipts int
	if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM iori.operation_receipts WHERE application_id = $1`, appID).
		Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("expected one durable receipt for the application reservation, found %d: %v", receipts, err)
	}

	envIntent := filepath.Join(fixture.directory, "environment.json")
	op = invoke(0, "env", "create", "--app", confirmedAppID, "--name", "cli-extra", "--intent-file", envIntent)
	envReceipt := new(ioriv1.EnvironmentReservationReceipt)
	var environmentID string
	if err := admin.QueryRow(t.Context(), `SELECT environment_id FROM iori.environments
		WHERE application_id = $1 AND name = 'cli-extra' AND NOT confirmed`, confirmedAppID).Scan(&environmentID); err != nil {
		t.Fatalf("additional environment was not reserved under the confirmed application: %v", err)
	}
	if op.GetResponse().UnmarshalTo(envReceipt) != nil ||
		envReceipt.GetEnvironment().GetApplicationId() != confirmedAppID || envReceipt.GetEnvironment().GetEnvironmentId() != environmentID ||
		!proto.Equal(op, invoke(0, "resume", "--intent-file", envIntent)) {
		t.Fatal("CLI receipt did not identify the reserved environment")
	}
}
