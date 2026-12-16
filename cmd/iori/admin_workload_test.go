// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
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

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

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
		err := waitAdminProjectGrant(t.Context(), func(context.Context) (bool, error) {
			return false, nil
		})
		var timeout *adminProjectPollTimeoutError
		if !errors.As(err, &timeout) || !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != adminProjectPollTimeout {
			t.Fatalf("expected the Kaname operation polling timeout after %v, got %v", adminProjectPollTimeout, err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err = waitAdminProjectGrant(ctx, func(context.Context) (bool, error) {
			return false, nil
		})
		if errors.As(err, &timeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a caller deadline must keep its original meaning, got %v", err)
		}
	})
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
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	client, err := ioriclient.NewChildRegistrationClient(ioriclient.ChildRegistrationConfig{
		Origin: server.URL, CAFile: ca,
		Credentials: func(context.Context) (ioriclient.Credential, error) {
			credentials.Add(1)
			return ioriclient.Credential{SubjectID: subject, ClientID: "fixture-client", Bearer: bearer}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	file, err := adminProjectGrantFile(dir, server.URL, subject, grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveAdminProjectGrant(file, adminProjectGrantState{Ticket: ticket, Done: true}); err != nil {
		t.Fatal(err)
	}
	for attempt := range 2 {
		got, alreadyDone, err := completeAdminProjectGrant(t.Context(), client, subject, grant, file, io.Discard)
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
