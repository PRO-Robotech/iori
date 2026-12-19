// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const getGrantTestBinding = "acb00000000000000001"

func TestGetGrantRequiresOneExactBindingAndProject(t *testing.T) {
	t.Setenv("IORI_PROFILE", "selected")
	scope := " --project " + getTestProject
	exact := "get grant " + getGrantTestBinding + scope
	for _, tc := range []struct{ args, output string }{
		{exact, "table"},
		{"get --project " + getTestProject + " grant/" + getGrantTestBinding + " -o wide", "wide"},
		{"get grant --project=" + getTestProject + " -o name " + getGrantTestBinding, "name"},
		{exact + " --output json", "json"},
	} {
		cmd, err := parseCommand(strings.Fields(tc.args))
		if err != nil || cmd.name != "grant get" || cmd.profile != "selected" || cmd.resourceID != getGrantTestBinding ||
			cmd.parentID != getTestProject || cmd.output != tc.output {
			t.Fatalf("invalid binding parser result for %q: %+v, %v", tc.args, cmd, err)
		}
	}
	for _, args := range []string{
		"get grants", "get grant", "get grants " + getGrantTestBinding + scope, "get grant" + scope,
		"get grant " + getGrantTestBinding, "get grant " + getGrantTestBinding + " --project acc00000000000000001",
		"get grant " + getGrantTestBinding + " --project=", "get grant private" + scope,
		"get grant/" + getGrantTestBinding + "/private" + scope, exact + scope, exact + " extra",
		exact + " --account acc00000000000000001", exact + " --app=", exact + " --env=",
		exact + " --page-size 1", exact + " --page-token private", exact + " -o yaml",
	} {
		var out, diag bytes.Buffer
		code := run(t.Context(), strings.Fields(args), &out, &diag)
		if code != 2 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), "private") {
			t.Fatalf("invalid grant request %q returned %d, %q, %q", args, code, &out, &diag)
		}
	}
	var out, diag bytes.Buffer
	code := run(t.Context(), []string{"get", "grant", "--help"}, &out, &diag)
	if code != 0 || diag.Len() != 0 || !strings.Contains(out.String(), "bindingId from the project grant receipt") {
		t.Fatal("get grant help does not explain where to find the binding ID")
	}
}

func TestProjectGrantOutput(t *testing.T) {
	grant := ioriclient.KanameProjectGrantDetails{
		BindingID: getGrantTestBinding, ProjectID: getTestProject, RoleID: adminProjectOperatorRole,
		SubjectType: "user", SubjectID: "usr00000000000000001", TargetType: "resources", Status: "REVOKED",
		Targets: []ioriclient.KanameProjectGrantTarget{
			{Type: "iori.application", ID: getTestApp}, {Type: "iori.environment", ID: getTestEnv},
		},
	}
	var out bytes.Buffer
	for _, format := range []string{"table", "wide", "name", "json"} {
		out.Reset()
		if err := writeProjectGrant(&out, format, grant); err != nil {
			t.Fatal(err)
		}
		switch format {
		case "name":
			if out.String() != "grant/"+grant.BindingID+"\n" {
				t.Fatalf("invalid name output %q", out.String())
			}
		case "json":
			expected := `{"bindingId":"acb00000000000000001","projectId":"prj00000000000000001",` +
				`"roleId":"role02c272c55c094e54","subjectType":"user","subjectId":"usr00000000000000001",` +
				`"targetType":"resources","targets":[{"type":"iori.application","id":"iap-0123456789abcdefg"},` +
				`{"type":"iori.environment","id":"ien-0123456789abcdefg"}],"status":"REVOKED"}` + "\n"
			if out.String() != expected {
				t.Fatalf("unexpected JSON projection %q", out.String())
			}
		default:
			for _, cell := range []string{"STATUS", "TARGET TYPE", grant.Status, grant.BindingID, grant.RoleID,
				grant.SubjectType, grant.SubjectID, grant.TargetType, "iori.application/" + getTestApp, "iori.environment/" + getTestEnv} {
				if !strings.Contains(out.String(), cell) {
					t.Fatalf("missing %q in %s output %q", cell, format, out.String())
				}
			}
			if strings.Contains(out.String(), grant.ProjectID) != (format == "wide") {
				t.Fatalf("unexpected Project ID display in %s", format)
			}
		}
	}
}
