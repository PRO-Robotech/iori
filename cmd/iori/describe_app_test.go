// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestApplyAndDeployShareExactMutation(t *testing.T) {
	root := "env/" + getTestEnv
	options := " --if-revision 3 --wait --intent-file update.intent.json"
	expected, err := parseCommand(strings.Fields("deploy --env " + getTestEnv + " --spec app.yaml" + options))
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"apply " + root + " -f app.yaml", "apply -f app.yaml " + root, "apply --filename=app.yaml --env " + root,
		"deploy " + root + " -f app.yaml", "deploy -f app.yaml env " + getTestEnv, "deploy --env " + root + " --filename app.yaml"} {
		cmd, err := parseCommand(strings.Fields(input + options))
		if err != nil || !reflect.DeepEqual(cmd, expected) {
			t.Errorf("inconsistent command %s: %v", input, err)
		}
	}
	for _, input := range []string{"apply " + root + " -f one --spec two", "deploy -f one -f two " + root,
		"apply " + root + " --env " + getTestEnv + " -f one", "apply -f one", "apply --env " + root + " --env " + getTestEnv + " -f one",
		"apply app/" + getTestApp + " -f one", "apply env/env/" + getTestEnv + " -f one", "deploy env env/" + getTestEnv + " -f one",
		"apply " + root + " -f one --if-empty --if-revision 3", "apply " + root + " --filename="} {
		if _, err := parseCommand(strings.Fields(input)); err == nil {
			t.Errorf("accepted ambiguous command %s", input)
		}
	}
}

type appCatalogFixture struct {
	fault string
	pages int
}

func (f *appCatalogFixture) GetApplication(_ context.Context, id string) (*ioriv1.Application, ioriclient.ResponseMeta, error) {
	return &ioriv1.Application{Id: id, AccountId: "acc1", ProjectId: getTestProject, Name: "demo", Registration: "confirmed"}, ioriclient.ResponseMeta{}, nil
}
func (f *appCatalogFixture) ListEnvironments(_ context.Context, id string, p ioriclient.CatalogPage) (*ioriv1.ListEnvironmentsResponse, ioriclient.ResponseMeta, error) {
	f.pages++
	token := "private-cursor"
	if id != getTestApp || f.pages > 2 || p.Size == nil || *p.Size != 100 || f.pages == 1 && p.Token != nil ||
		f.pages == 2 && (p.Token == nil || *p.Token != token) {
		return nil, ioriclient.ResponseMeta{}, errors.New("unexpected page request")
	}
	env := &ioriv1.Environment{Id: getTestEnv, Name: "prod", AccountId: "acc1", ProjectId: getTestProject, ApplicationId: id, Registration: "confirmed"}
	reply := &ioriv1.ListEnvironmentsResponse{Environments: []*ioriv1.Environment{env}}
	if f.pages == 1 {
		reply.NextPageToken = &token
	} else {
		env.Id, env.Name = "ien-00000000000000002", "staging"
		switch f.fault {
		case "duplicate":
			env.Id = getTestEnv
		case "project":
			env.ProjectId = "other"
		case "account":
			env.AccountId = "other"
		case "application":
			env.ApplicationId = "other"
		case "cursor":
			reply.NextPageToken = &token
		case "unavailable":
			return nil, ioriclient.ResponseMeta{}, errors.New("unavailable")
		}
	}
	return reply, ioriclient.ResponseMeta{}, nil
}

func TestDescribeAppPublishesOnlyCompleteScopedMetadata(t *testing.T) {
	for _, test := range []string{"table", "json", "account", "project", "application", "duplicate", "cursor", "unavailable"} {
		t.Run(test, func(t *testing.T) {
			client := &appCatalogFixture{fault: test}
			var out, diagnostics bytes.Buffer
			cmd := command{name: "app describe", resourceID: getTestApp, output: "table"}
			if test == "json" {
				cmd.output = "json"
			}
			code := runDescribeApplication(t.Context(), client, cmd, &out, &diagnostics)
			if client.pages != 2 || strings.Contains(out.String()+diagnostics.String(), "private-cursor") {
				t.Fatal("bad page sequence or exposed cursor")
			}
			if test != "table" && test != "json" {
				if code == 0 || out.Len() != 0 || diagnostics.Len() == 0 {
					t.Fatal("returned a partial environment list")
				}
				return
			}
			if code != 0 || !strings.Contains(out.String(), "prod") || !strings.Contains(out.String(), "staging") {
				t.Fatalf("invalid output %d %s", code, out.String())
			}
			if test == "json" {
				var view applicationDescription
				if json.Unmarshal(out.Bytes(), &view) != nil || len(view.Environments) != 2 || view.Application.ID != getTestApp {
					t.Fatal("invalid application description")
				}
			} else if !strings.Contains(out.String(), "env/"+getTestEnv) || !strings.Contains(out.String(), "app/"+getTestApp) {
				t.Fatal("missing actionable references")
			}
		})
	}
}
