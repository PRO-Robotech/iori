// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestAdminWorkloadOnlyAcceptsAnExactObjectAndKnownBinding(t *testing.T) {
	const (
		env     = "ien-00000000000000001"
		secret  = "ise-00000000000000001"
		config  = "icf-00000000000000001"
		binding = "acb00000000000000001"
	)
	for _, tc := range []struct {
		name   string
		args   string
		action bool
		kind   string
	}{
		{"grant one PostgreSQL order", "grant --database notes-db", false, "database"},
		{"read known PostgreSQL grant", "grant --database notes-db --binding " + binding, false, "database"},
		{"revoke an order", "revoke --database notes-db --binding " + binding, true, "database"},
		{"malformed PostgreSQL request", "grant --database notes/other", false, ""},
		{"two different kinds", "grant --database notes-db --secret " + secret, false, ""},
		{"duplicate PostgreSQL selector", "grant --database notes-db --database notes-db", false, ""},
		{"grant one Secret", "grant --secret " + secret, false, "secret"},
		{"read known Config grant", "grant --config " + config + " --binding " + binding, false, "config"},
		{"revoke known Secret grant", "revoke --secret " + secret + " --binding " + binding, true, "secret"},
		{"revoke without binding", "revoke --secret " + secret, true, ""},
		{"noncanonical binding", "revoke --config " + config + " --binding acb001", true, ""},
		{"wrong ID type", "grant --secret " + config, false, ""},
		{"two targets", "grant --config " + config + " --secret " + secret, false, ""},
		{"duplicate flag", "grant --config " + config + " --config " + config, false, ""},
		{"explicit empty flag", "grant --config " + config + " --secret=", false, ""},
		{"caller supplies role", "grant --config " + config + " --role another", false, ""},
		{"caller supplies subject", "grant --secret " + secret + " --subject another", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(strings.Fields(tc.args), "--env", env, "--app-intent", "first.intent.json")
			options, err := parseAdminWorkload(args)
			if tc.kind == "" {
				if err == nil {
					t.Fatal("accepted unscoped workload arguments")
				}
				return
			}
			if err != nil || options.revoke != tc.action || options.itemKind != tc.kind || options.envID != env ||
				options.intentFile != "first.intent.json" {
				t.Fatalf("did not accept the exact workload arguments: %+v, %v", options, err)
			}
		})
	}
}

func TestWorkloadRecoverySelectsOneApplicationWithoutSessionFiles(t *testing.T) {
	const app = "iap-00000000000000001"
	const base = "revoke --env ien-00000000000000001 --secret ise-00000000000000001 --binding acb00000000000000001"
	for _, args := range []string{"", "--app not-an-id", "--app " + app + "/other", "--app " + app + " --app-intent first.intent.json",
		"--app " + app + " --app " + app, "--app " + app + " --app-intent="} {
		if _, err := parseAdminWorkload(strings.Fields(base + " " + args)); err == nil {
			t.Fatalf("accepted invalid or ambiguous Application selection %q", args)
		}
	}
	options, err := parseAdminWorkload(strings.Fields(base + " --app " + app))
	if err != nil || options.appID != app || options.intentFile != "" || !options.revoke {
		t.Fatalf("unexpected recovery options %+v, %v", options, err)
	}
	var output bytes.Buffer
	ctx := context.WithValue(t.Context(), reservationGuidanceKey{}, true)
	reportWorkloadRevokeRecovery(ctx, &output, options, ioriclient.KanameProjectGrantTicket{}, ioriclient.ErrAmbiguous)
	if strings.Count(output.String(), "--app "+app+" --env "+options.envID) != 2 || strings.Contains(output.String(), "--app-intent") {
		t.Fatal("missing recovery commands for a new session", output.String())
	}
	if got := runAdminWorkload(t.Context(), profile{}, strings.Fields(base+" --app "+app), io.Discard, io.Discard); got != 2 {
		t.Fatal("workload enrollment recovery requires an attached workspace", got)
	}
}

func TestWorkloadGrantRecoveryCommandUsesOnlyTheExactBindingAndPublicIDs(t *testing.T) {
	const (
		app        = "iap-00000000000000001"
		env        = "ien-00000000000000001"
		binding    = "acb00000000000000001"
		intentFile = "private-original.intent.json"
	)
	attached := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, t.TempDir())
	ctx := context.WithValue(attached, reservationGuidanceKey{}, true)
	for _, target := range []string{"--secret ise-00000000000000001", "--config icf-00000000000000001", "--database notes-db"} {
		options, err := parseAdminWorkload(strings.Fields("grant --app-intent " + intentFile + " --env " + env + " " + target))
		if err != nil {
			t.Fatal(err)
		}
		var diagnostics bytes.Buffer
		reportWorkloadGrantRecovery(attached, &diagnostics, options, app, binding)
		if diagnostics.Len() != 0 {
			t.Fatal("changed the scripted console reply")
		}
		reportWorkloadGrantRecovery(ctx, &diagnostics, options, app, "")
		wantLookup := "  workload get --app " + app + " --env " + env + " " + target + "\n"
		if !strings.HasSuffix(diagnostics.String(), wantLookup) || strings.Contains(diagnostics.String(), intentFile) {
			t.Fatal("expected a read-only lookup without leaking session details or guessing a binding")
		}
		lookup, err := parseAdminWorkload(strings.Fields(wantLookup)[1:])
		if err != nil || !lookup.lookup || lookup.revoke || lookup.bindingID != "" || lookup.checksDatabaseBinding() != (options.itemKind == "database") {
			t.Fatal("lookup command can perform a mutation or misses database recovery")
		}
		diagnostics.Reset()
		reportWorkloadGrantRecovery(ctx, &diagnostics, options, app, binding)
		lines := strings.Split(diagnostics.String(), "\n")
		if len(lines) < 3 || strings.Contains(diagnostics.String(), intentFile) {
			t.Fatal("missing recovery command or exposed the original session file")
		}
		command := strings.Fields(lines[1])
		if len(command) < 2 || command[0] != "workload" {
			t.Fatalf("expected a command for the attached console, got %q", lines[1])
		}
		recovery, err := parseAdminWorkload(command[1:])
		if err != nil || recovery.revoke || recovery.bindingID != binding || recovery.intentFile != "" ||
			recovery.appID != app || recovery.envID != env || recovery.itemKind != options.itemKind || recovery.itemID != options.itemID {
			t.Fatalf("recovery command does not read the exact binding for the original target: %q", lines[1])
		}
		if strings.Contains(diagnostics.String(), "recover databaseVersion from Kaname") != (recovery.itemKind == "database") {
			t.Fatal("the recovery command did not explain how to retrieve the PostgreSQL version")
		}
	}
}

func TestAdminWorkloadRejectsFilesOutsideAttachedSession(t *testing.T) {
	workspace := t.TempDir()
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, workspace)
	for _, path := range []string{"../first.intent.json", "./first.intent.json", "subdir/first.intent.json",
		filepath.Join(filepath.Dir(workspace), "first.intent.json"), workspace + "/../first.intent.json", "iori"} {
		var stderr bytes.Buffer
		args := []string{"grant", "--app-intent", path, "--env", "ien-00000000000000001", "--secret", "ise-00000000000000001"}
		if got := runAdminWorkload(ctx, profile{}, args, io.Discard, &stderr); got != 2 ||
			!strings.Contains(stderr.String(), "current session only") {
			t.Fatalf("accepted an unsafe file path %q: %d, %s", path, got, &stderr)
		}
	}
	if _, err := parseCommand([]string{"workload", "grant", "--help"}); err == nil {
		t.Fatal("the public CLI accepted an attached-only command")
	}
}

func TestWorkloadRevokeRecoveryGuidesExactConfirmationInTheSameConsole(t *testing.T) {
	const (
		env     = "ien-00000000000000001"
		binding = "acb00000000000000001"
	)
	for _, tc := range []struct {
		name        string
		interactive bool
		operation   string
		err         error
		want        bool
	}{
		{"lost response", true, "", ioriclient.ErrAmbiguous, true},
		{"accepted operation and lost confirmation", true, "iop00000000000000001", context.DeadlineExceeded, true},
		{"no accepted operation", true, "", ioriclient.ErrNativeKanameRequestDenied, false},
		{"scripted console", false, "", ioriclient.ErrAmbiguous, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, target := range []string{"--secret ise-00000000000000001", "--config icf-00000000000000001", "--database notes-db"} {
				args := "--app-intent first.intent.json --env " + env + " " + target + " --binding " + binding
				options, err := parseAdminWorkload(strings.Fields("revoke " + args))
				if err != nil {
					t.Fatal(err)
				}
				options.intentFile = filepath.Join(t.TempDir(), options.intentFile)
				ctx := context.WithValue(t.Context(), reservationGuidanceKey{}, tc.interactive)
				var output bytes.Buffer
				reportWorkloadRevokeRecovery(ctx, &output, options, ioriclient.KanameProjectGrantTicket{
					BindingID: binding, OperationID: tc.operation,
				}, tc.err)
				want := ""
				if tc.want {
					want = "Verify the exact workload binding in this console.\n  workload grant " + args + "\n" +
						"Run the following command only after Kaname confirms that it revoked the exact workload grant.\n" +
						"  workload revoke " + args + "\n"
				}
				if output.String() != want {
					t.Fatalf("recovery guidance = %q, want %q", output.String(), want)
				}
			}
		})
	}
}

func TestAdminWorkloadGrantMaterializationUsesRemainingBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const subject, bindingID = "user:usr00000000000000001", "acb00000000000000001"
		grant := ioriclient.WorkloadProjectGrant("prj00000000000000001", "sva00000000000000001", "secret", "ise-00000000000000001")
		ctx, cancel := context.WithTimeoutCause(t.Context(), adminWorkloadGrantTimeout, errAdminWorkloadGrantDeadline)
		defer cancel()
		started := time.Now()
		time.Sleep(24 * time.Second) // A prior operation used part of the shared budget.
		var polls []time.Duration
		read := func(ctx context.Context, gotSubject string, gotGrant ioriclient.KanameProjectGrant, gotID string) (*iamv1.AccessBinding, error) {
			if gotID != bindingID || gotSubject != subject || gotGrant.Subject != grant.Subject ||
				gotGrant.Targets[0] != grant.Targets[0] || gotGrant.ProjectID != grant.ProjectID || gotGrant.RoleID != grant.RoleID {
				t.Fatal("grant polling changed the exact binding, subject, or target")
			}
			at := time.Since(started)
			polls = append(polls, at)
			deadline, ok := ctx.Deadline()
			limit := started.Add(adminWorkloadGrantTimeout)
			if len(polls) == 1 {
				limit = started.Add(24*time.Second + adminProjectPollTimeout)
			}
			if !ok || !deadline.Equal(limit) {
				t.Fatalf("read deadline = %v, want %v", deadline, limit)
			}
			binding := &iamv1.AccessBinding{Status: iamv1.AccessBinding_ACTIVE}
			if at >= 53*time.Second {
				binding.MaterializedAt = timestamppb.Now()
			}
			return binding, nil
		}
		if err := waitActiveWorkloadGrant(ctx, read, subject, grant, bindingID); err != nil {
			t.Fatalf("the exact grant became materialized within the shared budget: %v", err)
		}
		for i, at := range polls[1:] {
			want := 300 * time.Millisecond
			for range i {
				want = min(2*want, 2*time.Second)
			}
			if at-polls[i] != want {
				t.Fatalf("poll backoff = %v, want %v", at-polls[i], want)
			}
		}
		if elapsed := time.Since(started); elapsed < 53*time.Second || elapsed >= adminWorkloadGrantTimeout {
			t.Fatalf("unexpected materialization time %v", elapsed)
		}
	})
}

func TestAdminWorkloadGrantReadOutcomes(t *testing.T) {
	unavailable := errors.New("synthetic GET unavailable")
	for _, tc := range []struct {
		name       string
		status     iamv1.AccessBinding_Status
		stamped    bool
		nextErr    error
		nextStatus iamv1.AccessBinding_Status
		expiry     time.Duration
		message    string
		found      error
		elapsed    time.Duration
		exchanges  int
	}{
		{name: "confirmed ACTIVE without materialization", status: iamv1.AccessBinding_ACTIVE,
			message: "materialization_pending", found: context.DeadlineExceeded, elapsed: 60 * time.Second},
		{name: "PENDING with a timestamp cannot pass", status: iamv1.AccessBinding_PENDING, stamped: true,
			message: "workload_grant_activation_timeout", found: context.DeadlineExceeded, elapsed: 25 * time.Second},
		{name: "GET unavailable after exact ACTIVE", status: iamv1.AccessBinding_ACTIVE, nextErr: unavailable,
			message: "workload_grant_read_failed", found: unavailable, elapsed: 300 * time.Millisecond, exchanges: 2},
		{name: "credential changes during the wait", status: iamv1.AccessBinding_ACTIVE, nextErr: errAdminWorkloadPrimaryLogin,
			message: errAdminWorkloadPrimaryLogin.Error(), found: errAdminWorkloadPrimaryLogin, elapsed: 300 * time.Millisecond, exchanges: 2},
		{name: "revocation during the wait", status: iamv1.AccessBinding_ACTIVE, nextStatus: iamv1.AccessBinding_REVOKED,
			message: "Kaname revoked the exact workload grant", elapsed: 300 * time.Millisecond, exchanges: 2},
		{name: "enrollment expiry caps the wait", status: iamv1.AccessBinding_ACTIVE, expiry: time.Second,
			message: context.DeadlineExceeded.Error(), found: context.DeadlineExceeded, elapsed: time.Second},
		{name: "already materialized", status: iamv1.AccessBinding_ACTIVE, stamped: true, exchanges: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				if tc.expiry != 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.expiry)
					defer cancel()
				}
				ctx, cancel := context.WithTimeoutCause(ctx, adminWorkloadGrantTimeout, errAdminWorkloadGrantDeadline)
				defer cancel()
				var count int
				read := func(context.Context, string, ioriclient.KanameProjectGrant, string) (*iamv1.AccessBinding, error) {
					count++
					binding := &iamv1.AccessBinding{Status: tc.status}
					if tc.stamped {
						binding.MaterializedAt = timestamppb.Now()
					}
					if count > 1 {
						if tc.nextErr != nil {
							return nil, tc.nextErr
						}
						if tc.nextStatus == iamv1.AccessBinding_REVOKED {
							binding.Status = tc.nextStatus
						}
					}
					return binding, nil
				}
				started := time.Now()
				err := waitActiveWorkloadGrant(ctx, read, "", ioriclient.KanameProjectGrant{}, "")
				switch {
				case tc.message == "" && err != nil:
					t.Fatalf("unexpected grant failure %v", err)
				case tc.message != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.message)):
					t.Fatalf("expected %q, got %v", tc.message, err)
				case tc.found != nil && !errors.Is(err, tc.found):
					t.Fatalf("expected wrapped %v, got %v", tc.found, err)
				}
				if elapsed := time.Since(started); elapsed != tc.elapsed {
					t.Fatalf("wait time = %v, want %v", elapsed, tc.elapsed)
				}
				if tc.exchanges != 0 && count != tc.exchanges {
					t.Fatalf("issued %d exact GETs, want %d", count, tc.exchanges)
				}
			})
		})
	}
}

func TestAdminWorkloadGrantOperationDeadlineIsDistinct(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		err := waitKanameOperation(t.Context(), func(context.Context) (bool, error) {
			return false, nil
		})
		var timeout *adminProjectPollTimeoutError
		if !errors.As(err, &timeout) || !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != adminProjectPollTimeout {
			t.Fatalf("expected the Kaname operation polling timeout after %v, got %v", adminProjectPollTimeout, err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err = waitKanameOperation(ctx, func(context.Context) (bool, error) {
			return false, nil
		})
		if errors.As(err, &timeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a caller deadline must keep its original meaning, got %v", err)
		}
	})
}

func TestAdminDatabaseWorkloadGrantRecoversOriginalRegistrationAndBinding(t *testing.T) {
	const user = "usr00000000000000001"
	const subject, bearer = "user:" + user, "fixture.user.credential"
	const project, environment = "prj00000000000000001", "ien-00000000000000001"
	const operationID, bindingID = "iop00000000000000001", "acb00000000000000001"
	source := "db-" + strings.Repeat("a", 64)
	grant := ioriclient.WorkloadProjectGrant(project, "sva00000000000000001", "database", source)
	stamp := time.UnixMicro(1760000000123456).UTC()
	const wantVersion = "initial-1760000000123456"
	binding := &iamv1.AccessBinding{
		Id: bindingID, Status: iamv1.AccessBinding_ACTIVE, ScopeId: project, ScopeType: "iam.project",
		RoleId: grant.RoleID, Subjects: []*iamv1.Subject{grant.Subject}, GrantedByUserId: user, MaterializedAt: timestamppb.Now(),
		Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{Resources: grant.Targets}}},
	}
	metadata, err := anypb.New(&iamv1.CreateAccessBindingMetadata{AccessBindingId: bindingID})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := anypb.New(binding)
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(message proto.Message) []byte {
		raw, err := protojson.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	registrationReply := marshal(&iamv1.RegisterChildResponse{Version: timestamppb.New(stamp)})
	grantReply := marshal(&operation.Operation{
		Id: operationID, Done: true, PrincipalType: "user", PrincipalId: user, CreatedBy: user,
		Metadata: metadata, Result: &operation.Operation_Response{Response: receipt},
	})
	bindingReply := marshal(binding)
	foreign := proto.CloneOf(binding)
	foreign.GrantedByUserId = "usr00000000000000002"
	foreignReply := marshal(foreign)
	otherTarget := proto.CloneOf(binding)
	otherTarget.GetTarget().GetResources().GetResources()[0].Id = "db-" + strings.Repeat("b", 64)
	otherTargetReply := marshal(otherTarget)
	otherSubject := proto.CloneOf(binding)
	otherSubject.Subjects[0].Id = "sva00000000000000002"
	otherSubjectReply := marshal(otherSubject)
	otherRole := proto.CloneOf(binding)
	otherRole.RoleId = "rol00000000000000002"
	otherRoleReply := marshal(otherRole)
	revoked := proto.CloneOf(binding)
	revoked.Status = iamv1.AccessBinding_REVOKED
	revoked.RevokedAt, revoked.RevokedByUserId = timestamppb.Now(), user
	revokedReply := marshal(revoked)
	const revokeOperationID = "iop00000000000000002"
	revokeMetadata, err := anypb.New(&iamv1.RevokeAccessBindingMetadata{AccessBindingId: bindingID})
	if err != nil {
		t.Fatal(err)
	}
	revokeReceipt, err := anypb.New(revoked)
	if err != nil {
		t.Fatal(err)
	}
	revokeReply := marshal(&operation.Operation{
		Id: revokeOperationID, Done: true, PrincipalType: "user", PrincipalId: user, CreatedBy: user,
		Metadata: revokeMetadata, Result: &operation.Operation_Response{Response: revokeReceipt},
	})
	var registrations, grants, bindingReads, revocations atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bearer {
			t.Error("the PostgreSQL operation changed the granting user")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.RequestURI() {
		case "POST /iam/v1/childRegistrations:register":
			var request iamv1.RegisterChildRequest
			body, err := io.ReadAll(r.Body)
			if err != nil || protojson.Unmarshal(body, &request) != nil || request.GetResourceType() != "iori.database" ||
				request.GetResourceId() != source || request.GetParentId() != environment || request.GetProjectId() != project {
				t.Error("the PostgreSQL registration changed its coordinates")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if registrations.Add(1) == 1 {
				panic(http.ErrAbortHandler) // Kaname committed the registration before the response was lost.
			}
			_, _ = w.Write(registrationReply)
		case "POST /iam/v1/accessBindings":
			grants.Add(1)
			var request iamv1.CreateAccessBindingRequest
			body, err := io.ReadAll(r.Body)
			if err != nil || protojson.Unmarshal(body, &request) != nil || request.GetScopeType() != "iam.project" ||
				request.GetScopeId() != project || request.GetRoleId() != grant.RoleID ||
				len(request.GetSubjects()) != 1 || !proto.Equal(request.GetSubjects()[0], grant.Subject) ||
				!proto.Equal(request.GetTarget(), binding.GetTarget()) {
				t.Error("the PostgreSQL grant changed its scope, role, subject, or target")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write(grantReply)
		case "GET /operations/" + operationID:
			_, _ = w.Write(grantReply)
		case "POST /iam/v1/accessBindings/" + bindingID + ":revoke":
			revocations.Add(1)
			_, _ = w.Write(revokeReply)
		case "GET /iam/v1/accessBindings/" + bindingID:
			switch bindingReads.Add(1) {
			case 1:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 3:
				_, _ = w.Write(foreignReply)
			case 4:
				_, _ = w.Write(otherTargetReply)
			case 6:
				_, _ = w.Write(otherSubjectReply)
			case 7:
				_, _ = w.Write(otherRoleReply)
			case 8:
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"private response from Kaname"}`))
			default:
				if revocations.Load() > 0 {
					_, _ = w.Write(revokedReply)
					return
				}
				_, _ = w.Write(bindingReply)
			}
		default:
			t.Error("unexpected PostgreSQL grant request")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	dir := protectedFixtureDir(t)
	const app = "iap-00000000000000001"
	ctx := context.WithValue(t.Context(), reservationGuidanceKey{}, true)
	var diagnostics bytes.Buffer
	var checkedBeforePoll bool
	wantCheck := "workload grant --app " + app + " --env " + environment + " --database notes-db --binding " + bindingID
	client := adminWorkloadTestClient(t, server, dir, func(context.Context) (ioriclient.Credential, error) {
		if grants.Load() == 1 && !checkedBeforePoll {
			checkedBeforePoll = true
			if !strings.Contains(diagnostics.String(), wantCheck) {
				t.Error("the server can be polled before the exact read command is printed")
			}
		}
		return ioriclient.Credential{SubjectID: subject, ClientID: "fixture-client", Bearer: bearer}, nil
	})
	file, err := adminProjectGrantFile(dir, server.URL, subject, grant)
	if err != nil {
		t.Fatal(err)
	}
	register := func(ctx context.Context) (*adminDatabaseGrantRegistration, error) {
		version, err := client.RegisterDatabase(ctx, project, environment, source, subject)
		return &adminDatabaseGrantRegistration{SourceID: source, Version: version}, err
	}
	complete := func() (ioriclient.KanameProjectGrantTicket, bool, error) {
		options := adminWorkloadOptions{envID: environment, itemKind: "database", itemID: "notes-db"}
		reportRecovery := func(bindingID string) {
			reportWorkloadGrantRecovery(ctx, &diagnostics, options, app, bindingID)
		}
		return completeAdminProjectGrant(ctx, client, subject, grant, file, &diagnostics, register, reportRecovery)
	}
	if ticket, _, err := complete(); !errors.Is(err, ioriclient.ErrAmbiguous) || ticket.BindingID != "" ||
		registrations.Load() != 1 || grants.Load() != 0 || bindingReads.Load() != 0 || diagnostics.Len() != 0 {
		t.Fatalf("a lost registration response yielded a grant or another request: %v", err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a registration failure retained a claim on an unsubmitted access binding")
	}
	ticket, done, err := complete()
	if err != nil || done || ticket.BindingID != bindingID || ticket.OperationID != operationID || !checkedBeforePoll {
		t.Fatalf("a deliberate repeat failed to recover the original registration: %v", err)
	}
	confirm := func(file string, bindingCheck bool) (adminWorkloadResult, error) {
		result := adminWorkloadResult{BindingID: bindingID, Target: grant.Targets[0]}
		var recoverVersion adminDatabaseVersionReader
		if bindingCheck {
			recoverVersion = func(context.Context, string) (string, error) { return "", nil }
		}
		err := result.confirmGrant(t.Context(), client.ReadWorkloadGrant, subject, grant, file, recoverVersion)
		return result, err
	}
	if result, err := confirm(file, false); err == nil || result.DatabaseVersion != "" || result.Status != "" || bindingReads.Load() != 1 {
		t.Fatal("an unsuccessful exact GET returned a database version")
	}
	if result, err := confirm(file, false); err != nil || result.DatabaseVersion != wantVersion || result.Status != "ACTIVE" ||
		result.DatabaseVersionStatus != "" || bindingReads.Load() != 2 {
		t.Fatalf("a later exact GET did not recover the original receipt: %v", err)
	}
	for range 2 {
		if result, err := confirm(file, true); err == nil || result.DatabaseVersion != "" ||
			result.DatabaseVersionStatus != "" || result.Status != "" {
			t.Fatal("a binding with a different granter or source exposed the saved registration")
		}
	}
	if replay, alreadyDone, err := complete(); err != nil || !alreadyDone || replay != ticket ||
		registrations.Load() != 2 || grants.Load() != 1 || bindingReads.Load() != 4 {
		t.Fatalf("reusing the saved ticket changed the registration or grant: %v", err)
	}
	reconnectedFile, err := adminProjectGrantFile(protectedFixtureDir(t), server.URL, subject, grant)
	if err != nil {
		t.Fatal(err)
	}
	result, err := confirm(reconnectedFile, true)
	if err != nil || result.Status != "ACTIVE" || result.DatabaseVersion != "" || result.DatabaseVersionStatus != "unavailable" {
		t.Fatalf("reconnection should confirm the exact grant without a version: %+v, %v", result, err)
	}
	raw, err := json.Marshal(result)
	if err != nil || bytes.Contains(raw, []byte(`"databaseVersion":`)) ||
		!bytes.Contains(raw, []byte(`"databaseVersionStatus":"unavailable"`)) {
		t.Fatalf("reconnection misreported the database version in JSON: %s, %v", raw, err)
	}
	for _, name := range []string{"different workload subject", "different role", "denied caller"} {
		result, err := confirm(reconnectedFile, true)
		if err == nil || result.DatabaseVersion != "" || result.DatabaseVersionStatus != "" || result.Status != "" ||
			strings.Contains(err.Error(), "private response from Kaname") {
			t.Fatalf("%s obtained an unverified binding result: %+v, %v", name, result, err)
		}
	}
	if registrations.Load() != 2 || grants.Load() != 1 || bindingReads.Load() != 8 || revocations.Load() != 0 {
		t.Fatal("binding checks after reconnection performed a write or queried additional routes")
	}
	if ticket, err := client.RevokeWorkloadGrant(t.Context(), subject, grant, bindingID); err != nil ||
		ticket.OperationID != revokeOperationID || ticket.BindingID != bindingID {
		t.Fatalf("revoking the exact grant after reconnecting: %+v, %v", ticket, err)
	}
	if err := clearRevokedWorkloadTicket(reconnectedFile, bindingID); err != nil {
		t.Fatalf("revoke required a session receipt after reconnecting: %v", err)
	}
	if result, err := confirm(reconnectedFile, true); err == nil || !strings.Contains(err.Error(), "Kaname revoked the exact workload grant") ||
		result.Status != "" || result.DatabaseVersionStatus != "" || revocations.Load() != 1 || bindingReads.Load() != 11 {
		t.Fatalf("revoked grant yielded an active result: %+v, %v", result, err)
	}
}

func TestAdminDatabaseWorkloadGrantReadBackTiesVersionToTheExactReceipt(t *testing.T) {
	const subject, bindingID = "user:usr00000000000000001", "acb00000000000000001"
	source := "db-" + strings.Repeat("a", 64)
	grant := ioriclient.WorkloadProjectGrant("prj00000000000000001", "sva00000000000000001", "database", source)
	version := databaseidentity.RegisteredVersion(time.UnixMicro(1760000000123456).UTC())
	for _, name := range []string{"unpolled ticket", "missing record", "invalid record", "legacy record", "other binding", "other registration",
		"invalid version", "invalid operation", "expired enrollment"} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(protectedFixtureDir(t), "grant.json")
			state := adminProjectGrantState{
				Ticket:               ioriclient.KanameProjectGrantTicket{OperationID: "iop00000000000000001", BindingID: bindingID},
				DatabaseRegistration: &adminDatabaseGrantRegistration{SourceID: source, Version: version},
			}
			ctx := t.Context()
			want, wantErr := "", errAdminDatabaseGrantRegistration
			switch name {
			case "unpolled ticket":
				want, wantErr = version, nil
			case "legacy record":
				state.DatabaseRegistration = nil
			case "other binding":
				state.Ticket.BindingID = "acb00000000000000002"
			case "other registration":
				state.DatabaseRegistration.SourceID = "db-" + strings.Repeat("b", 64)
			case "invalid version":
				state.DatabaseRegistration.Version = "initial-01"
			case "invalid operation":
				state.Ticket.OperationID = "invalid"
			case "expired enrollment":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
				wantErr = context.DeadlineExceeded
			}
			switch name {
			case "missing record":
			case "invalid record":
				if err := os.WriteFile(file, []byte(`{"ticket":`), 0600); err != nil {
					t.Fatal(err)
				}
			default:
				if err := saveAdminProjectGrant(file, state); err != nil {
					t.Fatal(err)
				}
			}
			read := func(context.Context, string, ioriclient.KanameProjectGrant, string) (*iamv1.AccessBinding, error) {
				if name == "expired enrollment" {
					t.Error("expired enrollment reached the exact GET")
				}
				return &iamv1.AccessBinding{Status: iamv1.AccessBinding_ACTIVE, MaterializedAt: timestamppb.Now()}, nil
			}
			for _, bindingCheck := range []bool{false, true} {
				versionStatus, expectedErr := "", wantErr
				if bindingCheck && errors.Is(expectedErr, errAdminDatabaseGrantRegistration) {
					versionStatus, expectedErr = "unavailable", nil
				}
				status := ""
				if expectedErr == nil {
					status = "ACTIVE"
				}
				result := adminWorkloadResult{BindingID: bindingID}
				var recoverVersion adminDatabaseVersionReader
				if bindingCheck {
					recoverVersion = func(_ context.Context, savedVersion string) (string, error) { return savedVersion, nil }
				}
				err := result.confirmGrant(ctx, read, subject, grant, file, recoverVersion)
				if result.DatabaseVersion != want || result.DatabaseVersionStatus != versionStatus || result.Status != status ||
					!errors.Is(err, expectedErr) {
					t.Fatalf("bindingCheck=%t yielded an unexpected result: %+v, %v", bindingCheck, result, err)
				}
			}
		})
	}
}

func adminWorkloadTestClient(t *testing.T, server *httptest.Server, dir string,
	credentials ioriclient.CredentialProvider,
) *ioriclient.ChildRegistrationClient {
	t.Helper()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	client, err := ioriclient.NewChildRegistrationClient(ioriclient.ChildRegistrationConfig{
		Origin: server.URL, CAFile: ca, Credentials: credentials,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func TestAdminWorkloadCompletedGrantResumesWithExactGET(t *testing.T) {
	const userID, bindingID, bearer = "usr00000000000000001", "acb00000000000000001", "fixture.user.credential"
	const subject = "user:" + userID
	grant := ioriclient.WorkloadProjectGrant("prj00000000000000001", "sva00000000000000001", "config", "icf-00000000000000001")
	ticket := ioriclient.KanameProjectGrantTicket{OperationID: "iop00000000000000001", BindingID: bindingID}
	binding := &iamv1.AccessBinding{
		Id: bindingID, Status: iamv1.AccessBinding_ACTIVE, ScopeId: grant.ProjectID, ScopeType: "iam.project",
		RoleId: grant.RoleID, Subjects: []*iamv1.Subject{grant.Subject}, GrantedByUserId: userID, MaterializedAt: timestamppb.Now(),
		Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{Resources: grant.Targets}}},
	}
	materialized, err := protojson.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	var reads, credentials atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/iam/v1/accessBindings/"+bindingID || r.URL.RawQuery != "" ||
			r.Header.Get("Authorization") != "Bearer "+bearer || r.Header.Get("Origin") != "https://"+r.Host {
			t.Error("resuming did not read the exact binding under the current user")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if reads.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(materialized)
	}))
	t.Cleanup(server.Close)
	dir := protectedFixtureDir(t)
	client := adminWorkloadTestClient(t, server, dir, func(context.Context) (ioriclient.Credential, error) {
		credentials.Add(1)
		return ioriclient.Credential{SubjectID: subject, ClientID: "fixture-client", Bearer: bearer}, nil
	})
	file, err := adminProjectGrantFile(dir, server.URL, subject, grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveAdminProjectGrant(file, adminProjectGrantState{Ticket: ticket, Done: true}); err != nil {
		t.Fatal(err)
	}
	for attempt := range 2 {
		got, alreadyDone, err := completeAdminProjectGrant(t.Context(), client, subject, grant, file, io.Discard, nil, nil)
		if err != nil || !alreadyDone || got != ticket || reads.Load() != int32(attempt) {
			t.Fatalf("completed operation was not reused before the binding GET: %v", err)
		}
		err = waitActiveWorkloadGrant(t.Context(), client.ReadWorkloadGrant, subject, grant, got.BindingID)
		if attempt == 0 && (err == nil || !strings.HasPrefix(err.Error(), "workload_grant_read_failed")) {
			t.Fatalf("expected a classified GET failure, got %v", err)
		}
		if attempt == 1 && err != nil {
			t.Fatalf("resumed exact binding read failed: %v", err)
		}
	}
	if reads.Load() != 2 || credentials.Load() != 2 {
		t.Fatalf("expected one credential check and GET on each execution, got %d and %d", credentials.Load(), reads.Load())
	}
}
