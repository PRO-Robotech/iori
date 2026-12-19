// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestTeamCommandScope(t *testing.T) {
	const account = "acc00000000000000001"
	const email = "member+team@example.test"
	const invite = "member invite --account " + account + " --email " + email
	t.Setenv("IORI_PROFILE", "selected")
	for _, line := range []string{
		invite, "member invite --account " + account + " --email-file address",
		"account create --name project-team", "account status --operation iop00000000000000001", "member status --operation iop00000000000000001",
	} {
		cmd, err := parseCommand(strings.Fields(line))
		if err != nil || cmd.output != "table" || cmd.profile != "selected" {
			t.Errorf("unexpected team command result %v", err)
		}
	}
	for _, line := range []string{
		invite + " --role operator", invite + " --project prj00000000000000001", invite + " --email-file address",
		invite + " --account " + account, invite + " --email " + email, invite + " --profile ../outside", invite + " --intent-file=",
		invite + " -o name", invite + " --user usr00000000000000001", "member invite --email " + email,
		"member invite --account " + account + " --email invalid", "member invite --account " + account,
		"account create --name personal-cloud-admin", "account create --name acc00000000000000001",
		"account create --name team --owner usr00000000000000001", "account create --name team --name other",
		"member status --operation ior00000000000000001", "member status --operation iop00000000000000001 --email " + email,
		"account status --operation iop00000000000000001 --intent-file outside",
	} {
		var out, diag bytes.Buffer
		if code := run(t.Context(), strings.Fields(line), &out, &diag); code != 2 || out.Len() != 0 || diag.Len() == 0 || strings.Contains(diag.String(), email) {
			t.Errorf("accepted or exposed an invalid team command, exit=%d", code)
		}
	}
	for _, line := range []string{"member invite --account " + account + " --email-file ../outside --profile default", invite + " --profile other", "account create --name team --profile default --intent-file ../outside"} {
		if runAttachedAdminCommand(t.Context(), strings.Fields(line), io.Discard, io.Discard) != 2 {
			t.Error("attached session accepted a foreign profile or file")
		}
	}
	for _, line := range []string{"member invite --help", "help member invite", "member --help"} {
		var out bytes.Buffer
		if run(t.Context(), strings.Fields(line), &out, io.Discard) != 0 || !strings.Contains(out.String(), "--email-file") ||
			strings.Contains(out.String(), "project grant --") || strings.Contains(out.String(), "account create --") {
			t.Error("expected focused membership help")
		}
	}
}

func TestTeamIntentBindsInputsAndActor(t *testing.T) {
	const op = "iop00000000000000001"
	cat := &projectCatalog{userID: "usr00000000000000001", registrationOrigin: "https://registration.example.test"}
	cat.primary.APIURL = "https://api.example.test"
	cmd := command{name: "member invite", profile: "default", intentFile: protectedFixtureDir(t) + "/invite.intent"}
	open := func(address string) (*teamIntent, error) {
		return openTeamIntent(t.Context(), cmd, cat, "acc00000000000000001", address)
	}
	first, err := open("team@example.test")
	if err != nil || !first.fresh {
		t.Fatal("could not write initial intent", err)
	}
	second, err := open("team@example.test")
	if err != nil || second.fresh || !errors.Is(second.recordOutcome(cmd.name, op, "", "", 0), errTeamIntent) {
		t.Fatal("duplicate intent can submit")
	}
	if first.recordOutcome(cmd.name, op, "", "", 0) != nil || first.recordOutcome(cmd.name, op, "", "", 0) == nil {
		t.Fatal("intent did not complete exactly once")
	}
	if resumed, err := open("team@example.test"); err != nil || resumed.fresh || resumed.record.OperationID != op {
		t.Fatal("intent lost the accepted operation")
	}
	if _, err := open("other@example.test"); !errors.Is(err, errTeamIntent) {
		t.Fatal("intent switched the recipient")
	}
	cat.userID = "usr00000000000000002"
	if _, err := open("team@example.test"); !errors.Is(err, errTeamIntent) {
		t.Fatal("intent switched the user")
	}
}
