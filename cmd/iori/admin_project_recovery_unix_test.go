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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

func TestAdminProjectGrantRecoveryArguments(t *testing.T) {
	const exactStep = "iori.operator/" + adminProjectUserID
	const reservation = "ior00000000000000001"
	project := []string{"grant", "--project", adminProjectFixtureID}
	plan, err := parseAdminProject(append(slices.Clone(project), "--plan", "--reservation", reservation, "--app", reservationApp))
	if err != nil || !plan.plan || plan.resume != "" || plan.reservation != reservation || plan.application != reservationApp {
		t.Fatalf("could not plan without a write confirmation: %+v, %v", plan, err)
	}
	recovered, err := parseAdminProject(strings.Fields(strings.TrimPrefix(plan.resumeCommand(exactStep), "project ")))
	if err != nil || recovered.plan || recovered.resume != exactStep || recovered.project != plan.project ||
		recovered.reservation != plan.reservation || recovered.application != plan.application {
		t.Fatalf("resume command lost the exact confirmation or reservation: %+v, %v", recovered, err)
	}
	confirmed := append(slices.Clone(project), "--confirm", adminProjectFixtureID)
	for _, args := range [][]string{
		append(slices.Clone(project), "--resume", exactStep),
		append(slices.Clone(confirmed), "--plan", "--resume", exactStep),
		append(slices.Clone(confirmed), "--resume", exactStep, "--resume", exactStep),
		append(slices.Clone(confirmed), "--resume", "ioriextra/"+adminProjectUserID),
		append(slices.Clone(confirmed), "--resume", "iori.operator/"+adminProjectReader),
		append(slices.Clone(confirmed), "--resume", "iam.project.view/"+adminProjectUserID),
		append(slices.Clone(confirmed), "--resume", "iam.project.view"),
	} {
		if _, err := parseAdminProject(args); err == nil {
			t.Errorf("accepted invalid recovery arguments %q", args)
		}
	}
}

func TestAdminProjectGrantRecoveryRequiresExactSubjectRoleProjectAndTargetSet(t *testing.T) {
	expected := ioriclient.KanameProjectGrant{
		ProjectID: adminProjectFixtureID,
		RoleID:    adminProjectOperatorRole,
		Subject:   &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: adminProjectUserID},
		Targets:   []*iamv1.ResourceRef{{Type: "iori.application", Id: reservationApp}, {Type: "iori.environment", Id: reservationEnv}},
	}
	for _, tc := range []struct {
		name   string
		change func(*ioriclient.KanameProjectGrantDetails)
	}{
		{"exact reversed target order", nil},
		{"other project", func(g *ioriclient.KanameProjectGrantDetails) { g.ProjectID = "prj00000000000000002" }},
		{"other role", func(g *ioriclient.KanameProjectGrantDetails) { g.RoleID = adminProjectControllerRole }},
		{"other user", func(g *ioriclient.KanameProjectGrantDetails) { g.SubjectID = "usr00000000000000002" }},
		{"other subject type", func(g *ioriclient.KanameProjectGrantDetails) { g.SubjectType = "service_account" }},
		{"other target type", func(g *ioriclient.KanameProjectGrantDetails) { g.TargetType = "all_in_scope" }},
		{"other environment", func(g *ioriclient.KanameProjectGrantDetails) { g.Targets[0].ID = "ien-0123456789abcdefh" }},
		{"other application", func(g *ioriclient.KanameProjectGrantDetails) { g.Targets[1].ID = "iap-0123456789abcdefh" }},
		{"partial target set", func(g *ioriclient.KanameProjectGrantDetails) { g.Targets = g.Targets[:1] }},
		{"duplicate target", func(g *ioriclient.KanameProjectGrantDetails) { g.Targets[1] = g.Targets[0] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			visible := ioriclient.KanameProjectGrantDetails{
				BindingID: adminProjectBinding, ProjectID: expected.ProjectID, RoleID: expected.RoleID,
				SubjectType: "user", SubjectID: adminProjectUserID, Status: "ACTIVE", TargetType: "resources",
				Targets: []ioriclient.KanameProjectGrantTarget{{Type: "iori.environment", ID: reservationEnv}, {Type: "iori.application", ID: reservationApp}},
			}
			if tc.change != nil {
				tc.change(&visible)
			}
			if matchesAdminProjectGrant(expected, visible) != (tc.change == nil) {
				t.Fatal("recovery assigned the wrong result to the exact expected step")
			}
		})
	}
}

func TestAdminProjectGrantRecoveryAcrossSessions(t *testing.T) {
	const controllerBinding = "acb00000000000000002"
	grants := adminProjectReadGrants(adminProjectFixtureID, adminProjectReader, adminProjectControl)
	reader := projectGrantRecoveryBinding(adminProjectBinding, grants[0])
	controller := projectGrantRecoveryBinding(controllerBinding, grants[1])
	readerDetails, err := ioriclient.ProjectGrantDetails(reader, adminProjectFixtureID, adminProjectBinding)
	if err != nil {
		t.Fatal(err)
	}
	controllerDetails, err := ioriclient.ProjectGrantDetails(controller, adminProjectFixtureID, controllerBinding)
	if err != nil {
		t.Fatal(err)
	}
	accepted := projectGrantRecoveryOperation(t, controller, false)
	done := projectGrantRecoveryOperation(t, controller, true)
	var lists, reads, posts, polls atomic.Int32
	client, origin, dir := projectGrantRecoveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/iam/v1/projects/"+adminProjectFixtureID+"/ioriGrants":
			lists.Add(1)
			visible := []ioriclient.KanameProjectGrantDetails{readerDetails}
			if posts.Load() > 0 {
				visible = append(visible, controllerDetails)
			}
			_ = json.NewEncoder(w).Encode(ioriclient.KanameProjectGrantList{Grants: visible})
		case r.Method == http.MethodGet && r.URL.Path == "/iam/v1/accessBindings/"+adminProjectBinding:
			reads.Add(1)
			_, _ = w.Write(projectGrantRecoveryJSON(t, reader))
		case r.Method == http.MethodPost && r.URL.Path == "/iam/v1/accessBindings":
			posts.Add(1)
			var request iamv1.CreateAccessBindingRequest
			body, err := io.ReadAll(r.Body)
			if err != nil || protojson.Unmarshal(body, &request) != nil ||
				request.GetScopeType() != "iam.project" || request.GetScopeId() != adminProjectFixtureID ||
				request.GetRoleId() != grants[1].RoleID || len(request.GetSubjects()) != 1 ||
				!proto.Equal(request.GetSubjects()[0], grants[1].Subject) || !proto.Equal(request.GetTarget(), controller.GetTarget()) {
				t.Error("resume wrote a grant outside the single confirmed step")
			}
			_, _ = w.Write(accepted)
		case r.Method == http.MethodGet && r.URL.Path == "/operations/"+adminProjectOperation:
			polls.Add(1)
			_, _ = w.Write(done)
		default:
			t.Errorf("unexpected recovery request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	options := adminProjectOptions{project: adminProjectFixtureID, plan: true}
	var stdout, stderr bytes.Buffer
	if err := recoverAdminProjectGrants(t.Context(), client, origin, dir, adminProjectSubject, options, grants, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	readerStep, controllerStep := adminProjectGrantStep(grants[0]), adminProjectGrantStep(grants[1])
	plan := stdout.String()
	for _, part := range []string{readerStep, "ACTIVE", adminProjectBinding, "NOT_VISIBLE", adminProjectViewerRole,
		"iam.project/" + adminProjectFixtureID, options.resumeCommand(controllerStep), "only if you know"} {
		if !strings.Contains(plan, part) {
			t.Errorf("plan omitted %q: %s", part, plan)
		}
	}
	if strings.Contains(plan, options.resumeCommand(readerStep)) || posts.Load() != 0 {
		t.Fatal("the plan tried to write or suggested writing an already active step")
	}
	options.plan, options.resume = false, readerStep
	stdout.Reset()
	if err := recoverAdminProjectGrants(t.Context(), client, origin, dir, adminProjectSubject, options, grants, &stdout, &stderr); err != nil ||
		!strings.Contains(stdout.String(), adminProjectBinding) || posts.Load() != 0 || reads.Load() != 1 {
		t.Fatalf("exact active step did not verify without a POST: %v", err)
	}
	options.resume = "iam.project.view/sva00000000000000003"
	if err := recoverAdminProjectGrants(t.Context(), client, origin, dir, adminProjectSubject, options, grants, &stdout, &stderr); err == nil ||
		!strings.Contains(err.Error(), "outside this user's exact project grant package") || lists.Load() != 2 || posts.Load() != 0 {
		t.Fatalf("resume permitted a different service account: %v", err)
	}
	options.resume = controllerStep
	stdout.Reset()
	if err := recoverAdminProjectGrants(t.Context(), client, origin, dir, adminProjectSubject, options, grants, &stdout, &stderr); err != nil ||
		!strings.Contains(stdout.String(), controllerBinding) || posts.Load() != 1 || polls.Load() != 1 || lists.Load() != 3 {
		t.Fatalf("resume did not submit and verify just the confirmed step: %v", err)
	}
}

func TestAdminProjectGrantRecoveryBlocksKnownOrIndeterminateResults(t *testing.T) {
	grants := adminProjectReadGrants(adminProjectFixtureID, adminProjectReader, adminProjectControl)
	binding := projectGrantRecoveryBinding(adminProjectBinding, grants[0])
	active, err := ioriclient.ProjectGrantDetails(binding, adminProjectFixtureID, adminProjectBinding)
	if err != nil {
		t.Fatal(err)
	}
	pending, revoked, duplicate := active, active, active
	pending.Status, revoked.Status, duplicate.BindingID = "PENDING", "REVOKED", "acb00000000000000002"
	for _, tc := range []struct {
		name       string
		visible    []ioriclient.KanameProjectGrantDetails
		listStatus int
		want       string
	}{
		{name: "pending", visible: []ioriclient.KanameProjectGrantDetails{pending}, want: "PENDING"},
		{name: "revoked", visible: []ioriclient.KanameProjectGrantDetails{revoked}, want: "REVOKED"},
		{name: "multiple exact matches", visible: []ioriclient.KanameProjectGrantDetails{active, duplicate}, want: projectGrantMultiple},
		{name: "forbidden list", listStatus: http.StatusForbidden},
		{name: "unavailable list", listStatus: http.StatusServiceUnavailable},
		{name: "active subject changed at exact read", visible: []ioriclient.KanameProjectGrantDetails{active}, want: "changed during verification"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, origin, dir := projectGrantRecoveryClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/iam/v1/projects/"+adminProjectFixtureID+"/ioriGrants":
					if tc.listStatus != 0 {
						w.WriteHeader(tc.listStatus)
						return
					}
					_ = json.NewEncoder(w).Encode(ioriclient.KanameProjectGrantList{Grants: tc.visible})
				case tc.name == "active subject changed at exact read" &&
					r.Method == http.MethodGet && r.URL.Path == "/iam/v1/accessBindings/"+adminProjectBinding:
					changed := projectGrantRecoveryBinding(adminProjectBinding, grants[1])
					_, _ = w.Write(projectGrantRecoveryJSON(t, changed))
				default:
					t.Errorf("unexpected recovery request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			})
			var stdout, stderr bytes.Buffer
			options := adminProjectOptions{project: adminProjectFixtureID, resume: adminProjectGrantStep(grants[0])}
			err := recoverAdminProjectGrants(t.Context(), client, origin, dir, adminProjectSubject, options, grants, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), tc.want) || stdout.Len() != 0 {
				t.Fatalf("unverified step reported as complete: %v %s", err, &stdout)
			}
		})
	}
}

func TestAdminProjectGrantRecoveryDoesNotRepeatAmbiguousPostFromSession(t *testing.T) {
	grants := adminProjectReadGrants(adminProjectFixtureID, adminProjectReader, adminProjectControl)
	var posts atomic.Int32
	client, origin, dir := projectGrantRecoveryClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/iam/v1/projects/"+adminProjectFixtureID+"/ioriGrants":
			_, _ = io.WriteString(w, `{"grants":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/iam/v1/accessBindings":
			posts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			t.Errorf("unexpected recovery request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	options := adminProjectOptions{project: adminProjectFixtureID, resume: adminProjectGrantStep(grants[0])}
	var stdout, stderr bytes.Buffer
	if err := recoverAdminProjectGrants(t.Context(), client, origin, dir, adminProjectSubject, options, grants, &stdout, &stderr); !errors.Is(err, ioriclient.ErrAmbiguous) {
		t.Fatalf("expected ambiguous outcome for the initial POST: %v", err)
	}
	if err := recoverAdminProjectGrants(t.Context(), client, origin, dir, adminProjectSubject, options, grants, &stdout, &stderr); err == nil ||
		!strings.Contains(err.Error(), projectGrantJournaled) || posts.Load() != 1 || stdout.Len() != 0 {
		t.Fatalf("second resume repeated a POST with unknown outcome: %v", err)
	}
	options.plan, options.resume = true, ""
	if err := recoverAdminProjectGrants(t.Context(), client, origin, dir, adminProjectSubject, options, grants, &stdout, &stderr); err != nil ||
		!strings.Contains(stdout.String(), projectGrantJournaled) ||
		strings.Contains(stdout.String(), options.resumeCommand(adminProjectGrantStep(grants[0]))) || posts.Load() != 1 {
		t.Fatalf("plan suggested resubmitting a step with unknown outcome: %v", err)
	}
}

func projectGrantRecoveryBinding(id string, grant ioriclient.KanameProjectGrant) *iamv1.AccessBinding {
	return &iamv1.AccessBinding{
		Id: id, ScopeType: "iam.project", ScopeId: grant.ProjectID, RoleId: grant.RoleID, Status: iamv1.AccessBinding_ACTIVE,
		Subjects: []*iamv1.Subject{grant.Subject},
		Target:   &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{Resources: grant.Targets}}},
	}
}

func projectGrantRecoveryOperation(t *testing.T, binding *iamv1.AccessBinding, done bool) []byte {
	t.Helper()
	metadata, err := anypb.New(&iamv1.CreateAccessBindingMetadata{AccessBindingId: binding.GetId()})
	if err != nil {
		t.Fatal(err)
	}
	op := &operation.Operation{
		Id: adminProjectOperation, PrincipalType: "user", PrincipalId: adminProjectUserID,
		CreatedBy: adminProjectUserID, Metadata: metadata, Done: done,
	}
	if done {
		response, err := anypb.New(binding)
		if err != nil {
			t.Fatal(err)
		}
		op.Result = &operation.Operation_Response{Response: response}
	}
	return projectGrantRecoveryJSON(t, op)
}

func projectGrantRecoveryJSON(t *testing.T, msg proto.Message) []byte {
	t.Helper()
	raw, err := protojson.Marshal(msg)
	if err != nil {
		t.Error(err)
	}
	return raw
}

func projectGrantRecoveryClient(t *testing.T, handle http.HandlerFunc) (*ioriclient.ChildRegistrationClient, string, string) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectedOrigin := "https://" + r.Host
		if strings.HasPrefix(r.URL.Path, "/operations/") {
			expectedOrigin = ""
		}
		if r.Header.Get("Authorization") != "Bearer "+adminProjectToken ||
			r.Header.Get("Origin") != expectedOrigin || r.Header.Get("Cookie") != "" {
			t.Errorf("%s did not use the original user's bound credential", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		handle(w, r)
	}))
	t.Cleanup(server.Close)
	dir := protectedTestDirectory(t)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	client, err := ioriclient.NewChildRegistrationClient(ioriclient.ChildRegistrationConfig{
		Origin: server.URL, CAFile: ca,
		GrantAccounts: ioriclient.ProjectGrantAccounts{ReaderID: adminProjectReader, ControllerID: adminProjectControl},
		Credentials: func(context.Context) (ioriclient.Credential, error) {
			return ioriclient.Credential{SubjectID: adminProjectSubject, ClientID: "fixture-client", Bearer: adminProjectToken}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	return client, server.URL, dir
}
