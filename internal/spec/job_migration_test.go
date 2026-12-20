// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package spec

import (
	"testing"

	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestMigrationDeclarationCommitsTheDatabaseOrderAndOnlyThatJob(t *testing.T) {
	plain := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{testJob()}}
	before, err := NormalizeV1(plain, Version3)
	if err != nil {
		t.Fatal(err)
	}
	request := proto.CloneOf(plain)
	request.Components[0].DatabaseMigration = &ioriv1.JobDatabaseMigration{
		EnvironmentId: "ien-0123456789abcdefg", RequestId: "postgres", RegisteredVersion: "initial-1796389931234567",
	}
	signed, err := NormalizeV1(request, Version3)
	if err != nil || before.Digest == signed.Digest || before.ComponentFingerprints["job"] == signed.ComponentFingerprints["job"] {
		t.Fatalf("missing migration coordinates in canonical plan: %v", err)
	}
	for _, change := range []func(*ioriv1.JobDatabaseMigration){
		func(m *ioriv1.JobDatabaseMigration) { m.EnvironmentId = "ien-0123456789abcdefh" },
		func(m *ioriv1.JobDatabaseMigration) { m.RequestId = "second" },
		func(m *ioriv1.JobDatabaseMigration) { m.RegisteredVersion = "initial-1796389931234568" },
	} {
		other := proto.CloneOf(request)
		change(other.Components[0].DatabaseMigration)
		candidate, err := NormalizeV1(other, Version3)
		if err != nil || candidate.Digest == signed.Digest || candidate.ComponentFingerprints["job"] == signed.ComponentFingerprints["job"] {
			t.Fatalf("approval replay across orders: %v", err)
		}
	}
	for name, change := range map[string]func(*ioriv1.ApplicationSpec, *ioriv1.ComponentSpec){
		"missing registration": func(_ *ioriv1.ApplicationSpec, c *ioriv1.ComponentSpec) { c.DatabaseMigration.RegisteredVersion = "" },
		"noncanonical registration": func(_ *ioriv1.ApplicationSpec, c *ioriv1.ComponentSpec) {
			c.DatabaseMigration.RegisteredVersion = "initial-01"
		},
		"invalid source": func(_ *ioriv1.ApplicationSpec, c *ioriv1.ComponentSpec) { c.DatabaseMigration.RequestId = "*" },
		"invalid environment": func(_ *ioriv1.ApplicationSpec, c *ioriv1.ComponentSpec) {
			c.DatabaseMigration.EnvironmentId = "not-an-environment"
		},
		"worker": func(_ *ioriv1.ApplicationSpec, c *ioriv1.ComponentSpec) { c.Kind = "worker"; c.RunKey = nil },
		"database order": func(s *ioriv1.ApplicationSpec, _ *ioriv1.ComponentSpec) {
			s.SchemaVersion = "2"
			s.DatabaseRequests = []*ioriv1.DatabaseRequest{{Id: "db", Class: DatabaseClassPostgresSmall}}
		},
		"extra component": func(s *ioriv1.ApplicationSpec, _ *ioriv1.ComponentSpec) {
			s.Components = append(s.Components, testWorker())
		},
		"unknown field": func(_ *ioriv1.ApplicationSpec, c *ioriv1.ComponentSpec) {
			c.DatabaseMigration.ProtoReflect().SetUnknown([]byte{0x20, 0x01})
		},
		"reserved output": func(_ *ioriv1.ApplicationSpec, c *ioriv1.ComponentSpec) {
			c.Bindings = []*ioriv1.EnvBinding{{Kind: "config", EnvName: "MIGRATION_DATABASE_URL", Key: "host", Ref: &ioriv1.ExternalRef{Id: "config", Version: "1"}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			invalid := proto.CloneOf(request)
			change(invalid, invalid.Components[0])
			if _, err := NormalizeV1(invalid, WriteVersion(invalid)); err == nil {
				t.Fatal("invalid migration accepted")
			}
		})
	}
}
