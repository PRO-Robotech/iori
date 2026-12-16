//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	adminProjectFixtureID = "prj00000000000000001"
	adminProjectUserID    = "usr00000000000000001"
	adminProjectSubject   = "user:" + adminProjectUserID
	adminProjectAccount   = "acc00000000000000001"
	adminProjectReader    = "sva00000000000000001"
	adminProjectControl   = "sva00000000000000002"
	adminProjectOperation = "iop00000000000000001"
	adminProjectBinding   = "acb00000000000000001"
	adminProjectToken     = "fixture.secret.bearer"
)

func TestAdminProjectRequiresExactConfirmationAndAllowedArguments(t *testing.T) {
	for _, args := range [][]string{
		{"list", "--account", adminProjectAccount},
		{"grant", "--project", adminProjectFixtureID},
		{"grant", "--project", adminProjectFixtureID, "--confirm", "prj00000000000000002"},
		{"grant", "--project", adminProjectFixtureID, "--confirm", adminProjectFixtureID, "--role", "other"},
		{"grant", "--project", adminProjectFixtureID, "--confirm", adminProjectFixtureID, "--reservation="},
		{"grant", "--project", adminProjectFixtureID, "--confirm", adminProjectFixtureID, "--reservation", adminProjectOperation},
	} {
		if _, err := parseAdminProject(args); err == nil {
			t.Fatalf("accepted invalid project arguments %q", args)
		}
	}
	valid := []string{"grant", "--project", adminProjectFixtureID, "--confirm", adminProjectFixtureID, "--reservation", "ior00000000000000001"}
	if parsed, err := parseAdminProject(valid); err != nil || parsed.project != adminProjectFixtureID || parsed.reservation == "" {
		t.Fatal("did not accept the selected Project and corresponding reservation coordinate")
	}
}

func TestAdminProjectListsVisibleProjectsAndReusesVerifiedGrantReceipt(t *testing.T) {
	var posts, polls, reads atomic.Int32
	grants := adminProjectReadGrants(adminProjectFixtureID, adminProjectReader, adminProjectControl)
	if len(grants) != 2 || grants[0].RoleID != adminProjectViewerRole || grants[1].RoleID != adminProjectViewerRole ||
		grants[0].Subject.GetId() != adminProjectReader || grants[1].Subject.GetId() != adminProjectControl ||
		!strings.HasPrefix(grants[0].Targets[0].GetType(), "iam.") || grants[0].Targets[0].GetId() != adminProjectFixtureID ||
		grants[1].Targets[0].GetId() != adminProjectFixtureID {
		t.Fatal("did not choose the minimum Project read grants for both installed identities")
	}
	grant := grants[0]
	metadata, err := anypb.New(&iamv1.CreateAccessBindingMetadata{AccessBindingId: adminProjectBinding})
	if err != nil {
		t.Fatal(err)
	}
	binding := &iamv1.AccessBinding{
		Id: adminProjectBinding, Status: iamv1.AccessBinding_ACTIVE, ScopeId: grant.ProjectID, ScopeType: "iam.project",
		RoleId: grant.RoleID, Subjects: []*iamv1.Subject{grant.Subject},
		Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{Resources: grant.Targets}}},
	}
	result, err := anypb.New(binding)
	if err != nil {
		t.Fatal(err)
	}
	op := &operation.Operation{
		Id: adminProjectOperation, PrincipalType: "user", PrincipalId: adminProjectUserID, CreatedBy: adminProjectUserID, Metadata: metadata,
	}
	pending, err := protojson.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	op.Done, op.Result = true, &operation.Operation_Response{Response: result}
	done, err := protojson.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := protojson.Marshal(binding)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer "+adminProjectToken || r.Header.Get("Cookie") != "" || r.TLS == nil {
			t.Error("Kaname did not receive the original user credential over HTTPS")
		}
		switch r.URL.Path {
		case "/iam/v1/me":
			_ = json.NewEncoder(w).Encode(map[string]any{"subject": adminProjectSubject, "userId": adminProjectUserID,
				"accounts": []map[string]string{{"accountId": adminProjectAccount, "accountName": "Personal"}}})
		case "/iam/v1/projects":
			if r.URL.Query().Get("accountId") != adminProjectAccount {
				t.Error("a different account was queried")
			}
			if r.URL.Query().Get("pageToken") == "" {
				_, _ = io.WriteString(w, `{"projects":[],"nextPageToken":"next=page"}`)
				return
			}
			if r.URL.Query().Get("pageToken") != "next=page" {
				t.Error("the cursor from Kaname was not preserved")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"projects": []map[string]string{
				{"id": adminProjectFixtureID, "accountId": adminProjectAccount, "name": "default"}}})
		case "/iam/v1/accessBindings":
			posts.Add(1)
			var request iamv1.CreateAccessBindingRequest
			body, err := io.ReadAll(r.Body)
			if err != nil || protojson.Unmarshal(body, &request) != nil || r.Method != http.MethodPost ||
				r.Header.Get("Origin") != "https://"+r.Host || request.GetScopeType() != "iam.project" ||
				request.GetScopeId() != adminProjectFixtureID || request.GetRoleId() != adminProjectViewerRole || len(request.GetSubjects()) != 1 ||
				request.GetSubjects()[0].GetId() != adminProjectReader {
				t.Error("project grant did not send its exact approved scope, role, and subject")
			}
			targets := request.GetTarget().GetResources().GetResources()
			if len(targets) != 1 || targets[0].GetType() != "iam.project" || targets[0].GetId() != adminProjectFixtureID {
				t.Error("project grant did not send only the selected project target")
			}
			_, _ = w.Write(pending)
		case "/operations/" + adminProjectOperation:
			polls.Add(1)
			_, _ = w.Write(done)
		case "/iam/v1/accessBindings/" + adminProjectBinding:
			reads.Add(1)
			if r.Header.Get("Origin") != "https://"+r.Host {
				t.Error("receipt read did not bind the canonical origin")
			}
			_, _ = w.Write(verified)
		default:
			t.Error("project client reached an unexpected path")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	dir := protectedTestDirectory(t)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	client, err := ioriclient.NewChildRegistrationClient(ioriclient.ChildRegistrationConfig{
		Origin: server.URL, CAFile: ca,
		Credentials: func(_ context.Context) (ioriclient.Credential, error) {
			return ioriclient.Credential{SubjectID: adminProjectSubject, ClientID: "fixture-client", Bearer: adminProjectToken}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	if projects, err := client.ListKanameProjects(t.Context(), adminProjectSubject); err != nil || len(projects) != 1 ||
		projects[0].ID != adminProjectFixtureID || projects[0].AccountID != adminProjectAccount {
		t.Fatalf("incomplete identity-scoped project catalog: %v", err)
	}
	for range 2 {
		var stdout, stderr bytes.Buffer
		if err := applyAdminProjectGrants(t.Context(), client, server.URL, dir, adminProjectSubject, grants[:1], &stdout, &stderr); err != nil ||
			!strings.Contains(stdout.String(), adminProjectBinding) || strings.Contains(stdout.String()+stderr.String(), adminProjectToken) {
			t.Fatalf("exact grant receipt did not complete safely: %v", err)
		}
	}
	if posts.Load() != 1 || polls.Load() != 1 || reads.Load() != 1 {
		t.Fatal("the repeated command did not reuse the exact existing grant")
	}
}
