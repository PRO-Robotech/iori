// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestTypedWriteReferencesBindTheSameIntent(t *testing.T) {
	t.Setenv("IORI_PROFILE", "default")
	const (
		account = "acc00000000000000001"
		project = "prj00000000000000001"
		user    = "usr00000000000000012"
		binding = "acb00000000000000012"
		app     = "iap-00000000000000001"
		env     = "ien-00000000000000001"
	)
	refs := strings.NewReplacer(account, "account/"+account, project, "project/"+project, app, "app/"+app,
		env, "env/"+env, user, "member/"+user, binding, "grant/"+binding)
	scopes := " --account " + account + " --project " + project
	pair := " --app " + app + " --env " + env
	for _, line := range []string{
		"member invite --account " + account + " --email-file address",
		"project create --account " + account + " --name service-a",
		"app create --project " + project + " --name service-a --env-name dev",
		"env create --app " + app + " --name production",
		"grant create" + scopes + " --user " + user + " --role iam.project.view",
		"grant create" + scopes + pair + " --user " + user + " --role iori.operator",
		"grant revoke " + binding + scopes + pair + " --confirm " + binding,
		"grant revoke " + binding + " --project " + project + " --confirm " + binding,
	} {
		t.Run(line, func(t *testing.T) {
			want, err := parseCommand(strings.Fields(line))
			if err != nil {
				t.Fatal(err)
			}
			got, err := parseCommand(strings.Fields(refs.Replace(line)))
			if err != nil || !reflect.DeepEqual(want, got) {
				t.Fatalf("typed arguments changed the command or reservation: %v", err)
			}
		})
	}
	for _, line := range []string{
		"member invite --account project/" + account + " --email-file address",
		"get projects --account account/",
		"project create --account account/account/" + account + " --name service-a",
		"app create --project app/" + project,
		"env create --app app/app/" + app,
		"grant create" + scopes + " --user account/" + user + " --role iam.project.view",
		"grant create" + scopes + " --user " + user + " --role iam.project.view --app app/",
		"grant revoke grant/" + binding + " --project " + project + " --confirm member/" + binding,
		"grant revoke grant/" + binding + " --project " + project + " --confirm grant/acb00000000000000013",
		"grant revoke grant/" + binding + " --project " + project + " --confirm grant/" + binding + " --env env/",
	} {
		if _, err := parseCommand(strings.Fields(line)); err == nil {
			t.Errorf("accepted ambiguous reference %q", line)
		}
	}
}

func TestAdminGrantReferencesRetainAddressAndExplicitConfirmation(t *testing.T) {
	const project = "prj00000000000000001"
	cmd, err := parseAdminProject(strings.Fields("grant --project project/" + project + " --confirm project/" + project))
	if err != nil || cmd.project != project {
		t.Errorf("project grant: %v", err)
	}
	for _, other := range []string{"account/" + project, "project/prj00000000000000002", "project/"} {
		if _, err := parseAdminProject(strings.Fields("grant --project project/" + project + " --confirm " + other)); err == nil {
			t.Error("accepted the wrong confirmation")
		}
	}
	const base = "grant --app app/iap-00000000000000001 --env env/ien-00000000000000001"
	for _, tc := range []struct{ flag, value string }{
		{"secret", "ise-00000000000000001"}, {"config", "icf-00000000000000001"},
	} {
		got, err := parseAdminWorkload(strings.Fields(base + " --" + tc.flag + " " + tc.flag + "/" + tc.value + " --binding grant/acb00000000000000001"))
		if err != nil || got.itemID != tc.value || got.itemKind != tc.flag || got.bindingID != "acb00000000000000001" || got.appID != "iap-00000000000000001" || got.envID != "ien-00000000000000001" {
			t.Errorf("workload %s lost exact scope: %v", tc.flag, err)
		}
	}
	if _, err := parseAdminWorkload(strings.Fields(base + " --database database/notes-db")); err == nil {
		t.Error("a database source reference is not an order request ID")
	}
}
