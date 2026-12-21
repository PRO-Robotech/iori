// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestInteractiveReservationGuidanceUsesOriginalIntentAndReceipt(t *testing.T) {
	for _, kind := range []string{"app", "env"} {
		t.Run(kind, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, dir)
			interactive := context.WithValue(ctx, reservationGuidanceKey{}, true)
			projectID, reservationID := ids.NewID("prj"), ids.NewID("ior")
			path := filepath.Join(dir, "original.intent.json")
			args := []string{kind, "create", "--intent-file", path}
			endpoint := "/iori/v1/applications"
			grant := fmt.Sprintf("project grant --project %s --confirm %s --reservation %s", projectID, projectID, reservationID)
			if kind == "app" {
				args = append(args, "--project", projectID, "--reserve-only")
			} else {
				args = append(args, "--app", reservationApp)
				endpoint = "/iori/v1/environments"
				grant += " --app " + reservationApp
			}
			var posts, reads atomic.Int32
			var wrongActor atomic.Bool
			fixture := configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "POST " + endpoint:
					posts.Add(1)
				case "GET /operations/" + reservationID:
					reads.Add(1)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				actor := "fixture-user"
				if wrongActor.Load() {
					actor = "wrong-user"
				}
				fmt.Fprint(w, reservationOperation(kind, reservationID, projectID, reservationApp, actor))
			})
			session, _, err := profileClient(ctx, "fixture", boundWithRegistration)
			if err != nil {
				t.Fatal(err)
			}
			defer session.client.CloseIdleConnections()
			session.nativeRegistration = &nativeRegistrationDriver{
				pin: cliintent.NativeRegistrationPin{Origin: "https://kaname.invalid", ClientID: "registration-fixture"},
				registerChild: func(context.Context, ioriclient.NativeRegistrationWrite, string) (time.Time, ioriclient.ResponseMeta, error) {
					return time.Time{}, ioriclient.ResponseMeta{HTTPStatus: http.StatusForbidden},
						&ioriclient.APIError{HTTPStatus: http.StatusForbidden, Code: codes.PermissionDenied}
				},
			}
			cmd, err := parseCommand(args)
			if err != nil {
				t.Fatal(err)
			}
			assertGuidance := func(output string) {
				t.Helper()
				for _, line := range []string{grant + "\n", "resume --intent-file original.intent.json\n", "resume --operation " + reservationID + "\n", "original user", "Reattaching starts a new session"} {
					if !strings.Contains(output, line) {
						t.Errorf("missing %q in stderr %q", line, output)
					}
				}
				for _, private := range []string{fixture.token, "registration-fixture", "fixture-user"} {
					if strings.Contains(output, private) {
						t.Error("reservation guidance disclosed credential material or identity values")
					}
				}
			}
			var diagnostic bytes.Buffer
			result, err := reserve(interactive, session, cmd, &diagnostic)
			if kind == "app" && (err != nil || result.operation.GetId() != reservationID) ||
				kind == "env" && (mutationExitCode(err) != 4 || result.operation != nil) {
				t.Fatalf("unexpected create result %v, stderr %q", err, &diagnostic)
			}
			assertGuidance(diagnostic.String())
			diagnostic.Reset()
			result, err = resume(interactive, session, path, false, &diagnostic)
			if mutationExitCode(err) != 4 || result.operation != nil || posts.Load() != 1 || reads.Load() != 1 {
				t.Fatalf("unexpected resume result %v after %d POSTs and %d GETs", err, posts.Load(), reads.Load())
			}
			assertGuidance(diagnostic.String())

			diagnostic.Reset()
			_, err = resume(ctx, session, path, false, &diagnostic)
			stage := map[string]string{"app": "application", "env": "environment"}[kind]
			if mutationExitCode(err) != 4 || diagnostic.String() != "Iori registration stage="+stage+" phase=register-response http=403 retry=false\n" {
				t.Fatalf("unexpected machine diagnostics %q, error %v", &diagnostic, err)
			}

			diagnostic.Reset()
			wrongActor.Store(true)
			cmd.intentFile = filepath.Join(dir, "different.intent.json")
			result, err = reserve(interactive, session, cmd, &diagnostic)
			if mutationExitCode(err) != 10 || result.operation != nil || strings.Contains(diagnostic.String(), grant) ||
				strings.Contains(diagnostic.String(), "Iori accepted the reservation") {
				t.Fatalf("displayed continuation for an unverified reservation, error %v, stderr %q", err, &diagnostic)
			}
		})
	}
}

func TestAdminHelpExplainsReservationContinuation(t *testing.T) {
	for _, topic := range []struct {
		name, receipt, grantSuffix string
	}{
		{"app", "application", ""},
		{"env", "environment", " --app APP_ID"},
	} {
		t.Run(topic.name, func(t *testing.T) {
			args := []string{topic.name, "create"}
			var out, stderr bytes.Buffer
			if code := showHelp(args, attachedConsoleHelp, &out, &stderr); code != 0 || stderr.Len() != 0 {
				t.Fatalf("admin help exit %d, stderr %q", code, &stderr)
			}
			for _, hint := range []string{
				"project grant --project PROJECT_ID --confirm PROJECT_ID --reservation RESERVATION_OPERATION_ID" + topic.grantSuffix + "\n",
				".operation.response." + topic.receipt, "resume --intent-file NAME in this same console session", "resume --operation RESERVATION_OPERATION_ID",
			} {
				if !strings.Contains(out.String(), hint) {
					t.Errorf("missing %q in %q", hint, &out)
				}
			}
			out.Reset()
			if code := showHelp(args, localHelp, &out, &stderr); code != 0 || strings.Contains(out.String(), "project grant") {
				t.Fatalf("ordinary help exit %d, stdout %q", code, &out)
			}
		})
	}
}

func TestFirstAssignmentHintUsesOnlyTheConfirmedSessionTarget(t *testing.T) {
	controller := ids.NewID("sva")
	t.Setenv("IORI_ADMIN_CONTROLLER_ID", controller)
	interactive := context.WithValue(t.Context(), reservationGuidanceKey{}, true)
	registration := &cliintent.NativeRegistration{}
	record := cliintent.Record{
		Intent:             cliintent.Intent{Kind: cliintent.ReserveApplication},
		Receipt:            &cliintent.Receipt{ReservationTarget: cliintent.Target{EnvironmentID: reservationEnv}},
		NativeRegistration: registration,
	}
	check := func(ctx context.Context, want bool) {
		t.Helper()
		var b bytes.Buffer
		reportFirstAssignment(ctx, &b, record)
		expected := "env assign --env " + reservationEnv + " --controller " + controller + " --expected-generation 0\n"
		jobOrder := strings.Index(b.String(), "save revision 1 and verify its receipt before assigning the controller")
		assignment := strings.Index(b.String(), expected)
		jobAssignment := strings.Index(b.String(), "--expected-generation 0 --expected-spec-revision 1\n")
		if want && (jobOrder < 0 || jobAssignment <= jobOrder || assignment <= jobAssignment) || !want && b.Len() != 0 {
			t.Errorf("incorrect assignment guidance for this stage: %q", b.String())
		}
	}
	check(interactive, false)
	registration.Environment.OperationID = ids.NewID("ior")
	check(interactive, false)
	registration.WorkloadIdentity.EnrollmentOperationID = ids.NewID("ior")
	check(t.Context(), false)
	check(interactive, true)
	record.Kind = cliintent.ReserveEnvironment
	registration.WorkloadIdentity = cliintent.WorkloadIdentityProgress{}
	check(interactive, true)
	t.Setenv("IORI_ADMIN_CONTROLLER_ID", "not-installed")
	check(interactive, false)
	t.Setenv("IORI_ADMIN_CONTROLLER_ID", controller)
	record.Receipt.ReservationTarget.EnvironmentID = "ien-bad --controller fake"
	check(interactive, false)
}

func TestWorkloadRecoveryGuidanceSeparatesSameSessionAndReattach(t *testing.T) {
	journal, actor, _, _ := readyIdentityEnrollment(t)
	failure := &nativeRegistrationFailure{stage: "workload", phase: "recover", cause: fmt.Errorf("untrusted marker")}
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, filepath.Dir(journal.Path()))
	var out bytes.Buffer
	reportReservationGuidance(ctx, &out, journal, failure)
	if out.Len() != 0 {
		t.Fatal("interactive instructions reached the machine interface")
	}
	reportReservationGuidance(context.WithValue(ctx, reservationGuidanceKey{}, true), &out, journal, failure)
	for _, want := range []string{"In this session, use resume --intent-file " + filepath.Base(journal.Path()), "auth status", "  auth login --acr 2\n  auth login --registration --acr 2\n  resume --operation " + journal.Record().Receipt.OperationID + "\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing guidance %q in %q", want, out.String())
		}
	}
	for _, blocked := range []string{filepath.Dir(journal.Path()), actor.SubjectID, "untrusted marker", "app create", "grant project"} {
		if strings.Contains(out.String(), blocked) {
			t.Errorf("misleading or private recovery output %q", blocked)
		}
	}
}
