// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func grantListTestGrant() KanameProjectGrantDetails {
	return KanameProjectGrantDetails{
		BindingID: grantReadTestBinding, ProjectID: projectCreateTestProject, RoleID: ProjectGrantImageUserRole,
		SubjectType: "user", SubjectID: grantReadTestUser, TargetType: "resources", Status: "ACTIVE",
		Targets: []KanameProjectGrantTarget{{Type: "iori.application", ID: grantReadTestApp}},
	}
}

func TestListKanameProjectGrantsUsesVerifiedRead(t *testing.T) {
	want := []KanameProjectGrantDetails{grantListTestGrant()}
	for _, tc := range []struct {
		name  string
		items []KanameProjectGrantDetails
	}{
		{"visible grant", want},
		{"empty project", []KanameProjectGrantDetails{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/iam/v1/projects/"+projectCreateTestProject+"/ioriGrants" ||
					r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Accept") != "application/json" ||
					r.Header.Get("Cookie") != "" || r.ContentLength != 0 {
					t.Error("expected the exact authenticated project grant list GET")
				}
				_ = json.NewEncoder(w).Encode(KanameProjectGrantList{Grants: tc.items})
			})
			got, err := client.ListKanameProjectGrants(t.Context(), projectCreateTestSubject, projectCreateTestProject)
			if err != nil || !reflect.DeepEqual(got, tc.items) || reads.Load() != 1 {
				t.Fatalf("unexpected list from %d reads: %+v, %v", reads.Load(), got, err)
			}
		})
	}
}

func TestListKanameProjectGrantsRejectsUnverifiedInputBeforeRead(t *testing.T) {
	client := newProjectCreateTestClient(t, "user:usr00000000000000002", func(http.ResponseWriter, *http.Request) {
		t.Error("invalid input reached the gateway")
	})
	for _, tc := range []struct {
		subject, projectID string
		code               int
	}{
		{projectCreateTestSubject, projectCreateTestProject + "?scopeType=iam.account", 2},
		{projectCreateTestSubject, "acc00000000000000001", 2},
		{"service_account:sva00000000000000001", projectCreateTestProject, 2},
		{projectCreateTestSubject, projectCreateTestProject, 3},
	} {
		got, err := client.ListKanameProjectGrants(t.Context(), tc.subject, tc.projectID)
		if got != nil || ExitCode(err) != tc.code {
			t.Fatalf("unverified input was accepted: %+v, %v", got, err)
		}
	}
}

func TestListKanameProjectGrantsValidatesProjection(t *testing.T) {
	grant, err := json.Marshal(grantListTestGrant())
	if err != nil {
		t.Fatal(err)
	}
	listed := func(items string) string { return `{"grants":[` + items + `]}` }
	raw := string(grant)
	for _, tc := range []struct {
		name, payload string
		status, code  int
	}{
		{"forbidden", `{"message":"private"}`, http.StatusForbidden, 4},
		{"redirect", "", http.StatusTemporaryRedirect, 1},
		{"raw Kaname list", `{"accessBindings":[],"nextPageToken":"private"}`, http.StatusOK, 1},
		{"null list", `{"grants":null}`, http.StatusOK, 1},
		{"foreign project", listed(strings.ReplaceAll(raw, projectCreateTestProject, "prj00000000000000002")), http.StatusOK, 1},
		{"unrelated role", listed(strings.ReplaceAll(raw, ProjectGrantImageUserRole, "rol00000000000000001")), http.StatusOK, 1},
		{"other target", listed(strings.ReplaceAll(raw, "iori.application", "registry.repository")), http.StatusOK, 1},
		{"duplicate grant", listed(raw + "," + raw), http.StatusOK, 1},
		{"unknown field", listed(strings.TrimSuffix(raw, "}") + `,"labels":{"owner":"private"}}`), http.StatusOK, 1},
		{"trailing value", listed(raw) + `{}`, http.StatusOK, 1},
		{"oversized body", listed(raw) + strings.Repeat(" ", projectGrantListReplyLimit), http.StatusOK, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			client := newProjectCreateTestClient(t, projectCreateTestSubject, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if tc.status == http.StatusTemporaryRedirect {
					w.Header().Set("Location", "/private")
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.payload)
			})
			got, err := client.ListKanameProjectGrants(t.Context(), projectCreateTestSubject, projectCreateTestProject)
			if got != nil || ExitCode(err) != tc.code || reads.Load() != 1 || strings.Contains(err.Error(), "private") {
				t.Fatalf("unexpected list from %d reads: %+v, %v", reads.Load(), got, err)
			}
		})
	}
}
