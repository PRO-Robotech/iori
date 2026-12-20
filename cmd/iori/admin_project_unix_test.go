//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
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

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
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
	const reservation = "ior00000000000000001"
	grant := []string{"grant", "--project", adminProjectFixtureID, "--confirm", adminProjectFixtureID}
	for _, args := range [][]string{
		{"list", "--account", adminProjectAccount},
		{"grant", "--project", adminProjectFixtureID},
		{"grant", "--project", adminProjectFixtureID, "--confirm", "prj00000000000000002"},
		append(grant, "--role", "other"),
		append(grant, "--reservation="),
		append(grant, "--reservation", adminProjectOperation),
		append(grant, "--app", reservationApp),
		append(grant, "--reservation", reservation, "--app="),
		append(grant, "--reservation", reservation, "--app", reservationEnv),
	} {
		if _, err := parseAdminProject(args); err == nil {
			t.Fatalf("accepted invalid project arguments %q", args)
		}
	}
	appGrant := append(grant, "--reservation", reservation)
	if parsed, err := parseAdminProject(appGrant); err != nil || parsed.project != adminProjectFixtureID ||
		parsed.reservation != reservation || parsed.application != "" {
		t.Fatal("did not accept the exact Application reservation")
	}
	envGrant := append(appGrant, "--app", reservationApp)
	if parsed, err := parseAdminProject(envGrant); err != nil || parsed.project != adminProjectFixtureID ||
		parsed.reservation != reservation || parsed.application != reservationApp {
		t.Fatal("did not accept the exact Environment reservation and its parent Application")
	}
}

func TestAdminProjectListsVisibleProjectsAndReusesVerifiedGrantReceipt(t *testing.T) {
	var posts, polls, reads atomic.Int32
	var noticeSeen atomic.Bool
	const recovery = "get grant/" + adminProjectBinding + " --project " + adminProjectFixtureID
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
			if r.URL.Query().Has("accountId") || r.URL.Query().Get("pageSize") != "25" {
				t.Error("project visibility must be determined by Kaname across accounts")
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
			if !noticeSeen.Load() {
				t.Error("polled the project operation before displaying its recovery command")
			}
			if polls.Add(1) == 1 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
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
	if projects, err := client.ListKanameProjects(t.Context(), adminProjectSubject, ""); err != nil || len(projects) != 1 ||
		projects[0].ID != adminProjectFixtureID || projects[0].AccountID != adminProjectAccount {
		t.Fatalf("incomplete identity-scoped project catalog: %v", err)
	}
	ctx := context.WithValue(t.Context(), reservationGuidanceKey{}, true)
	var attemptOut, notices bytes.Buffer
	writer := grantRecoveryCapture{Writer: &notices, command: recovery, seen: &noticeSeen}
	if err := applyAdminProjectGrants(ctx, client, server.URL, dir, adminProjectSubject, grants[:1], &attemptOut, writer); err == nil ||
		!noticeSeen.Load() || attemptOut.Len() != 0 || strings.Contains(notices.String(), adminProjectToken) {
		t.Fatalf("interrupted grant was reported as complete or cannot be checked: %v", err)
	}
	for range 2 {
		var stdout, stderr bytes.Buffer
		if err := applyAdminProjectGrants(t.Context(), client, server.URL, dir, adminProjectSubject, grants[:1], &stdout, &stderr); err != nil ||
			strings.Contains(stderr.String(), recovery) ||
			!strings.Contains(stdout.String(), adminProjectBinding) || strings.Contains(stdout.String()+stderr.String(), adminProjectToken) {
			t.Fatalf("exact grant receipt did not complete safely: %v", err)
		}
	}
	if posts.Load() != 1 || polls.Load() != 2 || reads.Load() != 1 {
		t.Fatal("the repeated command did not reuse the exact existing grant")
	}
}

type grantRecoveryCapture struct {
	io.Writer
	command string
	seen    *atomic.Bool
}

func (w grantRecoveryCapture) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(w.command)) {
		w.seen.Store(true)
	}
	return w.Writer.Write(p)
}

func TestProjectGrantGuidanceOnlyForVisibleIoriGrantShapes(t *testing.T) {
	ctx := context.WithValue(t.Context(), reservationGuidanceKey{}, true)
	grant := ioriclient.KanameProjectGrant{RoleID: adminProjectViewerRole, ProjectID: adminProjectFixtureID}
	var out bytes.Buffer
	reportProjectGrantRecovery(t.Context(), &out, grant, adminProjectBinding)
	reportProjectGrantRecovery(ctx, &out, grant, "private\n")
	bad := grant
	bad.ProjectID = "private\n"
	reportProjectGrantRecovery(ctx, &out, bad, "")
	bad = grant
	bad.RoleID = "rol194df6dc521732ed8" // iori.workload_use has a distinct read path.
	reportProjectGrantRecovery(ctx, &out, bad, adminProjectBinding)
	if out.Len() != 0 {
		t.Fatalf("unexpected recovery advice: %q", &out)
	}
	reportProjectGrantRecovery(ctx, &out, grant, "")
	if !strings.Contains(out.String(), "get grants --project "+grant.ProjectID+" -o wide") ||
		!strings.Contains(out.String(), "An empty list does not resolve the outcome") {
		t.Fatalf("missing recovery advice: %q", &out)
	}
}

func TestAdminProjectReservationGrantsOnlyTheVerifiedUserAndReservedObjects(t *testing.T) {
	const reservation = "ior00000000000000001"
	const secondEnv = "ien-0123456789abcdefh"
	project := ioriclient.KanameProject{ID: adminProjectFixtureID, AccountID: adminProjectAccount}
	app := &iamv1.ResourceRef{Type: "iori.application", Id: reservationApp}
	first := &iamv1.ResourceRef{Type: "iori.environment", Id: reservationEnv}
	second := &iamv1.ResourceRef{Type: "iori.environment", Id: secondEnv}
	user := &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: adminProjectUserID}
	controller := &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, Id: adminProjectControl}
	appGrants := []ioriclient.KanameProjectGrant{
		{ProjectID: project.ID, RoleID: "role02c272c55c094e54", Subject: user, Targets: []*iamv1.ResourceRef{app, first}},
		{ProjectID: project.ID, RoleID: "rol862867c9af78ae1ff", Subject: controller, Targets: []*iamv1.ResourceRef{first}},
		{ProjectID: project.ID, RoleID: "rol125f4a663a1b4206d", Subject: user, Targets: []*iamv1.ResourceRef{app}},
		{ProjectID: project.ID, RoleID: "role154357b4cfd85be9", Subject: user, Targets: []*iamv1.ResourceRef{app}},
	}
	envGrants := []ioriclient.KanameProjectGrant{
		{ProjectID: project.ID, RoleID: "role02c272c55c094e54", Subject: user, Targets: []*iamv1.ResourceRef{second}},
		{ProjectID: project.ID, RoleID: "rol862867c9af78ae1ff", Subject: controller, Targets: []*iamv1.ResourceRef{second}},
	}
	for _, tc := range []struct {
		name, kind, parentApp, operationID, projectID, accountID, principal string
		want                                                                []ioriclient.KanameProjectGrant
	}{
		{"exact-app", "app", "", reservation, project.ID, project.AccountID, adminProjectUserID, appGrants},
		{"other-application-profile", "app", "", reservation, project.ID, project.AccountID, adminProjectUserID, nil},
		{"other-environment-profile", "env", reservationApp, reservation, project.ID, project.AccountID, adminProjectUserID, nil},
		{"missing-recovery-profile", "app", "", reservation, project.ID, project.AccountID, adminProjectUserID, nil},
		{"other-workload-cluster", "app", "", reservation, project.ID, project.AccountID, adminProjectUserID, nil},
		{"missing-workload-key", "app", "", reservation, project.ID, project.AccountID, adminProjectUserID, nil},
		{"exact-second-env", "env", reservationApp, reservation, project.ID, project.AccountID, adminProjectUserID, envGrants},
		{"foreign-app-user", "app", "", reservation, project.ID, project.AccountID, "usr00000000000000002", nil},
		{"foreign-app-project", "app", "", reservation, "prj00000000000000002", project.AccountID, adminProjectUserID, nil},
		{"foreign-app-account", "app", "", reservation, project.ID, "acc00000000000000002", adminProjectUserID, nil},
		{"foreign-user", "env", reservationApp, reservation, project.ID, project.AccountID, "usr00000000000000002", nil},
		{"foreign-project", "env", reservationApp, reservation, "prj00000000000000002", project.AccountID, adminProjectUserID, nil},
		{"foreign-account", "env", reservationApp, reservation, project.ID, "acc00000000000000002", adminProjectUserID, nil},
		{"different-operation", "env", reservationApp, "ior00000000000000002", project.ID, project.AccountID, adminProjectUserID, nil},
		{"different-parent-app", "env", "iap-0123456789abcdefh", reservation, project.ID, project.AccountID, adminProjectUserID, nil},
		{"missing-parent-app", "env", "", reservation, project.ID, project.AccountID, adminProjectUserID, nil},
		{"parent-app-on-app-receipt", "app", reservationApp, reservation, project.ID, project.AccountID, adminProjectUserID, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			receipt := reservationOperation(tc.kind, tc.operationID, tc.projectID, reservationApp, tc.principal)
			receipt = strings.ReplaceAll(receipt, `"accountId":"account"`, `"accountId":"`+tc.accountID+`"`)
			if tc.kind == "env" {
				receipt = strings.Replace(receipt, reservationEnv, secondEnv, 1)
			}
			var response atomic.Value
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/operations/"+reservation ||
					r.Header.Get("Authorization") != "Bearer "+adminProjectToken {
					t.Error("Iori did not receive the exact read with the current caller's credential")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, response.Load().(string))
			}))
			t.Cleanup(server.Close)
			ca := filepath.Join(protectedTestDirectory(t), "ca.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); err != nil {
				t.Fatal(err)
			}
			credential := func(context.Context) (ioriclient.Credential, error) {
				return ioriclient.Credential{SubjectID: adminProjectSubject, ClientID: "fixture-client", Bearer: adminProjectToken}, nil
			}
			// Build the receipt as app create / env create would. Only the
			// application reservation binds Kubernetes federation material.
			key := filepath.Join(filepath.Dir(ca), "issuer.pem")
			public, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKIXPublicKey(public)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
				t.Fatal(err)
			}
			primary := profile{APIURL: server.URL, CAFile: ca, PortalURL: "https://iori-portal.example", Audience: "iori",
				Issuer: "https://kaname.example", PortalClientID: "fixture-client",
				Registration: &registrationProfile{PortalURL: "https://registration-portal.example", PortalClientID: "registration-client",
					WorkloadFederation: &workloadFederationProfile{ClusterID: "original", OIDCIssuer: "https://cluster.example",
						PublicKeyFile: key, VaultAudience: "urn:iori:test:workload", TTLSeconds: 3600}}}
			registration, err := primary.registrationLoginProfile()
			if err != nil {
				t.Fatal(err)
			}
			workload, err := newWorkloadIdentityRegistration(primary, nil)
			if err != nil {
				t.Fatal(err)
			}
			driver := nativeRegistrationDriver{recoveryProfile: newRegistrationRecoveryProfile(primary, registration), workloadIdentity: workload}
			if tc.name != "missing-recovery-profile" {
				receipt = strings.Replace(receipt, `"committedAt":`, `"recoveryProfile":"`+driver.recoveryDigest(tc.kind == "app")+`","committedAt":`, 1)
			}
			switch tc.name {
			case "other-application-profile":
				primary.Registration.PortalClientID = "changed-client"
			case "other-environment-profile":
				primary.PortalClientID = "changed-primary"
			case "other-workload-cluster":
				primary.Registration.WorkloadFederation.ClusterID = "changed"
			case "missing-workload-key", "exact-second-env":
				primary.Registration.WorkloadFederation.PublicKeyFile = filepath.Join(filepath.Dir(ca), "absent")
			}
			response.Store(receipt)
			grants, err := adminProjectReservationGrants(t.Context(), primary,
				credential, adminProjectUserID, project, reservation, tc.parentApp, adminProjectControl)
			if tc.want == nil {
				if err == nil || len(grants) != 0 {
					t.Fatal("returned grants for a receipt outside the exact reservation")
				}
				return
			}
			if err != nil || len(grants) != len(tc.want) {
				t.Fatalf("wanted %d exact grants, received %d: %v", len(tc.want), len(grants), err)
			}
			for i, want := range tc.want {
				have := grants[i]
				if have.ProjectID != want.ProjectID || have.RoleID != want.RoleID || !proto.Equal(have.Subject, want.Subject) ||
					len(have.Targets) != len(want.Targets) {
					t.Fatalf("grant %d has unexpected scope, role, subject or number of targets: %+v", i, have)
				}
				for j, target := range want.Targets {
					if !proto.Equal(have.Targets[j], target) {
						t.Fatalf("grant %d has unexpected target %v", i, have.Targets[j])
					}
				}
			}
		})
	}
}

func TestAdminProjectImageGrantDoesNotResubmitAfterAmbiguousResponse(t *testing.T) {
	t.Run("use", func(t *testing.T) { checkAdminProjectImageGrantAmbiguousResponse(t, adminProjectImageUserRole) })
	t.Run("publish", func(t *testing.T) { checkAdminProjectImageGrantAmbiguousResponse(t, adminProjectImagePublisherRole) })
}

func checkAdminProjectImageGrantAmbiguousResponse(t *testing.T, roleID string) {
	t.Helper()
	var posts atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		var request iamv1.CreateAccessBindingRequest
		body, err := io.ReadAll(r.Body)
		if err != nil || protojson.Unmarshal(body, &request) != nil {
			t.Error("could not decode the image grant")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		targets := request.GetTarget().GetResources().GetResources()
		if r.Method != http.MethodPost || r.URL.Path != "/iam/v1/accessBindings" ||
			len(targets) != 1 || targets[0].GetType() != "iori.application" || targets[0].GetId() != reservationApp ||
			request.GetRoleId() != roleID || request.GetScopeType() != "iam.project" ||
			request.GetScopeId() != adminProjectFixtureID || len(request.GetSubjects()) != 1 ||
			request.GetSubjects()[0].GetType() != iamv1.SubjectType_SUBJECT_TYPE_USER ||
			request.GetSubjects()[0].GetId() != adminProjectUserID {
			t.Error("image grant used a different subject, role, or target")
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	dir := protectedTestDirectory(t)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	client, err := ioriclient.NewChildRegistrationClient(ioriclient.ChildRegistrationConfig{
		Origin: server.URL, CAFile: ca,
		Credentials: func(context.Context) (ioriclient.Credential, error) {
			return ioriclient.Credential{SubjectID: adminProjectSubject, ClientID: "fixture-client", Bearer: adminProjectToken}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	grant := ioriclient.KanameProjectGrant{ProjectID: adminProjectFixtureID, RoleID: roleID,
		Subject: &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: adminProjectUserID},
		Targets: []*iamv1.ResourceRef{{Type: "iori.application", Id: reservationApp}}}
	var stdout, stderr bytes.Buffer
	if err := applyAdminProjectGrants(t.Context(), client, server.URL, dir, adminProjectSubject,
		[]ioriclient.KanameProjectGrant{grant}, &stdout, &stderr); !errors.Is(err, ioriclient.ErrAmbiguous) {
		t.Fatalf("first attempt should report an ambiguous response: %v", err)
	}
	if err := applyAdminProjectGrants(t.Context(), client, server.URL, dir, adminProjectSubject,
		[]ioriclient.KanameProjectGrant{grant}, &stdout, &stderr); err == nil ||
		!strings.Contains(err.Error(), "earlier grant outcome is unknown") {
		t.Fatalf("retry should preserve the unknown grant state: %v", err)
	}
	if posts.Load() != 1 || stdout.Len() != 0 {
		t.Fatal("retry resubmitted a possibly applied grant or published a success")
	}
}
