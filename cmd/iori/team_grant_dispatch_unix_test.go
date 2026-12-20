//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const teamGrantDispatchOperation = "iop00000000000000047"

type teamGrantDispatchFixture struct {
	args                      []string
	intent                    *teamIntent
	active                    atomic.Bool
	memberReads, posts, polls atomic.Int32
}

func newTeamGrantDispatchFixture(t *testing.T, explicit bool, beforeMemberReply func(context.Context), postReply http.HandlerFunc) *teamGrantDispatchFixture {
	t.Helper()
	auth := configureAuthStatus(t)
	args := []string{"grant", "create", "--profile", authStatusFixtureProfile, "--account", adminProjectAccount,
		"--project", adminProjectFixtureID, "--user", teamCLIConfirmedUser, "--role", "iam.project.view", "-o", "json"}
	if explicit {
		args = append(args, "--intent-file", filepath.Join(auth.dir, "grant.intent.json"))
	}
	f := &teamGrantDispatchFixture{args: args}
	const bindingPath = "/iam/v1/accessBindings/" + teamBinding
	const grantType = "type.googleapis.com/kaname.cloud.iam.v1."
	binding := fmt.Sprintf(`{"id":%q,"scopeType":"iam.project","scopeId":%q,"roleId":%q,"grantedByUserId":%q,"subjects":[{"type":"SUBJECT_TYPE_USER","id":%q}],"target":{"resources":{"resources":[{"type":"iam.project","id":%q}]}},"status":"ACTIVE"}`,
		teamBinding, adminProjectFixtureID, ioriclient.ProjectGrantViewerRole, adminProjectUserID, teamCLIConfirmedUser, adminProjectFixtureID)
	metadata := fmt.Sprintf(`{"@type":%q,"accessBindingId":%q}`, grantType+"CreateAccessBindingMetadata", teamBinding)
	op := teamCLIOperation(teamGrantDispatchOperation, "test grant", metadata)
	var intentPath atomic.Pointer[string]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /iam/v1/me":
			fmt.Fprintf(w, `{"subject":%q,"userId":%q}`, adminProjectSubject, adminProjectUserID)
		case "GET /iam/v1/projects":
			fmt.Fprintf(w, `{"projects":[{"id":%q,"accountId":%q,"name":"demo"}]}`, adminProjectFixtureID, adminProjectAccount)
		case "GET /iam/v1/accounts/" + adminProjectAccount + "/memberships":
			f.memberReads.Add(1)
			if beforeMemberReply != nil {
				beforeMemberReply(r.Context())
			}
			state := "PENDING"
			if f.active.Load() {
				state = "ACTIVE"
			}
			fmt.Fprintf(w, `{"memberships":[{"id":%q,"userId":%q,"accountId":%q,"state":%q}]}`,
				teamCLIMembership, teamCLIConfirmedUser, adminProjectAccount, state)
		case "POST /iam/v1/accessBindings":
			f.posts.Add(1)
			marker := readTeamCLITestIntent(t, *intentPath.Load())
			if marker.OperationID != "" || marker.ResourceID != "" || marker.Exit != 0 {
				t.Error("the POST requires a fresh dispatch marker")
			}
			checkTeamGrantDispatchPayload(t, r)
			if postReply != nil {
				postReply(w, r)
				return
			}
			io.WriteString(w, op+`,"done":false}`)
		case "GET /operations/" + teamGrantDispatchOperation:
			f.polls.Add(1)
			fmt.Fprintf(w, `%s,"done":true,"response":{"@type":%q,%s}`, op, grantType+"AccessBinding", strings.TrimPrefix(binding, "{"))
		case "GET " + bindingPath:
			io.WriteString(w, binding)
		default:
			t.Errorf("unexpected grant request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	primary := auth.profile
	primary.Issuer = server.URL
	primary.CAFile = filepath.Join(auth.dir, "grant-ca.pem")
	writeFixture(t, primary.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	cfgPath, err := profilePath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(primary)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, cfgPath, raw)
	registration, err := primary.registrationLoginProfile()
	if err != nil {
		t.Fatal(err)
	}
	primaryPath, err := credentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	registrationPath, err := registrationCredentialPath(authStatusFixtureProfile)
	if err != nil {
		t.Fatal(err)
	}
	auth.save(t, primaryPath, primary, adminProjectUserID, adminProjectAccount, "2", primary.Audience, auth.expires)
	auth.save(t, registrationPath, registration, adminProjectUserID, adminProjectAccount, "2", registration.Audience, auth.expires)
	cmd, err := parseCommand(args)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := openKanameCatalog(t.Context(), cmd.profile)
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.kaname.CloseIdleConnections()
	f.intent, err = newTeamIntent(t.Context(), cmd, catalog, cmd.teamAccount, cmd.parentID, cmd.resourceID, cmd.teamGrantRole)
	if err != nil {
		t.Fatal(err)
	}
	intentPath.Store(&f.intent.path)
	return f
}

func checkTeamGrantDispatchPayload(t *testing.T, r *http.Request) {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	var input iamv1.CreateAccessBindingRequest
	expected := &iamv1.CreateAccessBindingRequest{
		ScopeType: "iam.project", ScopeId: adminProjectFixtureID, RoleId: ioriclient.ProjectGrantViewerRole,
		Subjects: []*iamv1.Subject{{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: teamCLIConfirmedUser}},
		Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{
			Resources: []*iamv1.ResourceRef{{Type: "iam.project", Id: adminProjectFixtureID}},
		}}},
	}
	if err != nil || protojson.Unmarshal(raw, &input) != nil || !proto.Equal(&input, expected) ||
		r.URL.RawQuery != "" || r.Header.Get("Origin") != "https://"+r.Host {
		t.Error("grant sent an unexpected payload or origin")
	}
}

func TestTeamGrantIntentRetriesAfterPreflightRefusal(t *testing.T) {
	for _, tc := range []struct {
		name     string
		explicit bool
	}{{"default journal", false}, {"explicit journal", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTeamGrantDispatchFixture(t, tc.explicit, nil, nil)
			var diagnostics bytes.Buffer
			exit := run(t.Context(), f.args, io.Discard, &diagnostics)
			if _, err := os.Lstat(f.intent.path); exit != 4 || !errors.Is(err, os.ErrNotExist) || f.posts.Load() != 0 ||
				!strings.Contains(diagnostics.String(), "repeat the same command") {
				t.Fatalf("preflight exit %d, marker error %v, diagnostic %s", exit, err, &diagnostics)
			}
			f.active.Store(true)
			var first, recovered bytes.Buffer
			if exit := run(t.Context(), f.args, &first, io.Discard); exit != 0 ||
				!strings.Contains(first.String(), teamGrantDispatchOperation) {
				t.Fatalf("retry after joining exited %d (%s)", exit, &first)
			}
			f.active.Store(false)
			if exit := run(t.Context(), f.args, &recovered, io.Discard); exit != 0 || recovered.String() != first.String() ||
				f.posts.Load() != 1 || f.memberReads.Load() != 2 || f.polls.Load() != 2 {
				t.Fatalf("accepted operation did not recover by reads only: exit %d, POSTs %d, member reads %d, polls %d",
					exit, f.posts.Load(), f.memberReads.Load(), f.polls.Load())
			}
		})
	}
}

func TestTeamGrantIntentRetriesWhenFinalCredentialCheckFails(t *testing.T) {
	var interrupt atomic.Bool
	f := newTeamGrantDispatchFixture(t, true, func(context.Context) {
		if interrupt.CompareAndSwap(false, true) {
			path, err := registrationCredentialPath(authStatusFixtureProfile)
			if err != nil || os.Rename(path, path+".original") != nil {
				t.Error("could not interrupt the registration credential before the write")
			}
		}
	}, nil)
	f.active.Store(true)
	var diagnostics bytes.Buffer
	exit := run(t.Context(), f.args, io.Discard, &diagnostics)
	if _, err := os.Lstat(f.intent.path); exit != 3 || !errors.Is(err, os.ErrNotExist) || f.posts.Load() != 0 ||
		!strings.Contains(diagnostics.String(), "auth login --registration") {
		t.Fatalf("credential failure exited %d, marker error %v, diagnostic %s", exit, err, &diagnostics)
	}
	path, err := registrationCredentialPath(authStatusFixtureProfile)
	if err != nil || os.Rename(path+".original", path) != nil {
		t.Fatal("could not restore the registration credential")
	}
	if exit := run(t.Context(), f.args, io.Discard, io.Discard); exit != 0 || f.posts.Load() != 1 || f.memberReads.Load() != 2 {
		t.Fatalf("retry after restoring the credential exited %d, POSTs %d, member reads %d", exit, f.posts.Load(), f.memberReads.Load())
	}
}

func TestTeamGrantIntentPreservesPostOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply http.HandlerFunc
		exit  int
		saved int
	}{
		{"lost reply", func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
		}, 10, 0},
		{"invalid JSON", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "{") }, 10, 0},
		{"unverified ticket", func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, teamCLIOperation(teamGrantDispatchOperation, "wrong ticket", `{"@type":"type.googleapis.com/kaname.cloud.iam.v1.CreateAccessBindingMetadata"}`)+`,"done":false}`)
		}, 10, 0},
		{"rejected", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, 4, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTeamGrantDispatchFixture(t, true, nil, tc.reply)
			f.active.Store(true)
			for range 2 {
				var diagnostics bytes.Buffer
				if exit := run(t.Context(), f.args, io.Discard, &diagnostics); exit != tc.exit {
					t.Fatalf("exit %d, want %d: %s", exit, tc.exit, &diagnostics)
				}
			}
			record := readTeamCLITestIntent(t, f.intent.path)
			if record.OperationID != "" || record.Exit != tc.saved || f.posts.Load() != 1 ||
				f.memberReads.Load() != 1 || f.polls.Load() != 0 {
				t.Fatalf("POST outcome replayed or replaced: %+v, POSTs %d, member reads %d, polls %d",
					record, f.posts.Load(), f.memberReads.Load(), f.polls.Load())
			}
		})
	}
}

func TestTeamGrantIntentClaimsOneConcurrentPost(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	twoReaders, releasePost := make(chan struct{}), make(chan struct{})
	var reads atomic.Int32
	f := newTeamGrantDispatchFixture(t, false, func(ctx context.Context) {
		if reads.Add(1) == 2 {
			close(twoReaders)
		}
		select {
		case <-twoReaders:
		case <-ctx.Done():
		}
	}, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-releasePost:
			const metadata = `{"@type":"type.googleapis.com/kaname.cloud.iam.v1.CreateAccessBindingMetadata","accessBindingId":"` + teamBinding + `"}`
			io.WriteString(w, teamCLIOperation(teamGrantDispatchOperation, "test grant", metadata)+`,"done":false}`)
		case <-r.Context().Done():
		}
	})
	f.active.Store(true)
	results := make(chan int, 2)
	for range 2 {
		go func() { results <- run(ctx, f.args, io.Discard, io.Discard) }()
	}
	select {
	case exit := <-results:
		if exit != 10 {
			t.Fatalf("competing invocation returned %d while the POST was still in progress", exit)
		}
	case <-ctx.Done():
		t.Fatal("concurrent CLI invocation did not observe the dispatch marker")
	}
	close(releasePost)
	select {
	case exit := <-results:
		if exit != 0 {
			t.Fatalf("the dispatch owner returned %d", exit)
		}
	case <-ctx.Done():
		t.Fatal("the dispatch owner did not recover its receipt")
	}
	if exit := run(ctx, f.args, io.Discard, io.Discard); exit != 0 ||
		f.posts.Load() != 1 || f.memberReads.Load() != 2 || f.polls.Load() != 2 {
		t.Fatalf("the accepted intent did not recover by reads only: exit %d, POSTs %d, member reads %d, polls %d",
			exit, f.posts.Load(), f.memberReads.Load(), f.polls.Load())
	}
}

func TestTeamGrantIntentKeepsLegacyTerminalRecord(t *testing.T) {
	f := newTeamGrantDispatchFixture(t, true, nil, nil)
	if err := f.intent.claim(); err != nil || f.intent.recordOutcome("grant create", "", "", "", 4) != nil {
		t.Fatal("could not prepare the legacy terminal record")
	}
	f.active.Store(true)
	if exit := run(t.Context(), f.args, io.Discard, io.Discard); exit != 4 || f.memberReads.Load() != 0 || f.posts.Load() != 0 {
		t.Fatalf("legacy intent was reopened: exit %d, member reads %d, POSTs %d", exit, f.memberReads.Load(), f.posts.Load())
	}
}
