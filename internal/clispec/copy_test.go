// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package clispec

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const copyTestAccount = "acc0123456789abcdefg"
const copyTestSourceApp = "iap-0123456789abcdefg"
const copyTestTargetApp = "iap-0123456789abcdefh"

func TestCopyPortableCommandAndAppImageAreExplicit(t *testing.T) {
	pin := "registry.example/iori/apps/" + copyTestAccount + "--" + copyTestSourceApp + "@sha256:" + strings.Repeat("a", 64)
	worker := &ioriv1.ComponentSpec{
		ComponentId: "app", Kind: "worker", Image: pin, Replicas: proto.Int32(4),
		Command: &ioriv1.StringValues{Values: []string{"/bin/sleep"}}, Args: &ioriv1.StringValues{},
	}
	source := declaration(worker)
	options := CopyOptions{AccountID: copyTestAccount, ApplicationID: copyTestSourceApp}
	if got, err := Copy(source, nil, options); got != nil || err == nil || !strings.Contains(err.Error(), "--reuse-image") || !strings.Contains(err.Error(), "--copy-command") {
		t.Fatalf("source values were not gated on explicit choices: %v", err)
	}
	options.ReuseImage, options.CopyCommand = true, true
	got, err := Copy(source, nil, options)
	if err != nil || !proto.Equal(got, source) || got.Components[0].Args == nil || len(got.Components[0].Args.Values) != 0 {
		t.Fatalf("same-application copy changed its explicitly chosen definitions: %v", err)
	}
	got.Components[0].Command.Values[0] = "independent"
	if worker.Command.Values[0] != "/bin/sleep" {
		t.Fatal("copy shares source data")
	}
	options.ApplicationID = copyTestTargetApp
	if got, err := Copy(source, nil, options); got != nil || err == nil || !strings.Contains(err.Error(), "Import a pin") || strings.Contains(err.Error(), pin) {
		t.Fatalf("another app image repository was accepted or exposed: %v", err)
	}
	newPin := strings.Replace(pin, copyTestSourceApp, copyTestTargetApp, 1)
	got, err = Copy(source, declaration(&ioriv1.ComponentSpec{ComponentId: "app", Image: newPin}), options)
	if err != nil || got.Components[0].GetImage() != newPin {
		t.Fatalf("destination repository was not selected: %v", err)
	}
}

func TestCopyRebindsDependenciesAndJobWithoutSourceReferences(t *testing.T) {
	pin := "registry.example/copy@sha256:" + strings.Repeat("b", 64)
	old := &ioriv1.ExternalRef{Id: "ise-0123456789abcdefg", Version: "4"}
	source := &ioriv1.ApplicationSpec{SchemaVersion: "2", DatabaseRequests: []*ioriv1.DatabaseRequest{{Id: "old-db", Class: "postgres-small"}},
		Components: []*ioriv1.ComponentSpec{
			{ComponentId: "web", Kind: "web", Image: pin, ContainerPort: proto.Int32(8080),
				ReadinessProbe: &ioriv1.Probe{Path: "/ready", Port: 8080}, Route: &ioriv1.ExternalRef{Id: "original-route", Version: "1"},
				Bindings: []*ioriv1.EnvBinding{{Kind: "secret", EnvName: "TOKEN", Ref: old, Key: "old-key"}}},
			{ComponentId: "job", Kind: "job", Image: pin, RunKey: proto.String("old-run")},
		}}
	options := CopyOptions{ReuseImage: true}
	if got, err := Copy(source, nil, options); got != nil || err == nil || !strings.Contains(err.Error(), "new destination database") ||
		!strings.Contains(err.Error(), "destination secret binding") || !strings.Contains(err.Error(), "new runKey") || !strings.Contains(err.Error(), "destination route") {
		t.Fatalf("missing dependencies were accepted: %v", err)
	}
	connections := &ioriv1.ApplicationSpec{DatabaseRequests: []*ioriv1.DatabaseRequest{{Id: "fresh-db", Class: "postgres-small"}},
		Components: []*ioriv1.ComponentSpec{
			{ComponentId: "web", Route: &ioriv1.ExternalRef{Id: "original-route", Version: "2"},
				Bindings: []*ioriv1.EnvBinding{{Kind: "secret", EnvName: "TOKEN", Ref: old, Key: "old-key"}}},
			{ComponentId: "job", RunKey: proto.String("old-run")},
		}}
	if got, err := Copy(source, connections, options); got != nil || err == nil || !strings.Contains(err.Error(), "different objects") ||
		!strings.Contains(err.Error(), "different ID") || !strings.Contains(err.Error(), "new runKey") {
		t.Fatalf("source dependencies were reused: %v", err)
	}
	web, job := connections.Components[0], connections.Components[1]
	web.Route.Id = "fresh-route"
	web.Bindings[0].Ref = &ioriv1.ExternalRef{Id: "ise-0123456789abcdefh", Version: "1"}
	web.Bindings[0].Key = "fresh-key"
	job.RunKey = proto.String("fresh-run")
	got, err := Copy(source, connections, options)
	if err != nil || got.GetSchemaVersion() != "2" || got.GetDatabaseRequests()[0].GetId() != "fresh-db" ||
		got.Components[0].GetRunKey() != "fresh-run" || !proto.Equal(got.Components[1].GetRoute(), web.Route) ||
		!proto.Equal(got.Components[1].GetBindings()[0], web.Bindings[0]) || got.Components[1].GetReadinessProbe().GetPath() != "/ready" {
		t.Fatalf("destination copy did not preserve portable fields with the new dependencies: %v", err)
	}
}
