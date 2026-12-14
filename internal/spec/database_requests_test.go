// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package spec

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseRequestsArePartOfTheCanonicalRevision(t *testing.T) {
	request := databaseRequestSpec()
	original := proto.CloneOf(request)
	normalized, err := NormalizeV1(request, WriteVersion(request))
	if err != nil || WriteVersion(request) != Version4 || !proto.Equal(request, original) {
		t.Fatalf("schema 2 normalization changed the input or failed: %v", err)
	}
	const requests = `"databaseRequests":[{"class":"postgres-small","id":"primary"},{"class":"postgres-small","id":"secondary"}]`
	if !bytes.Contains(normalized.JSON, []byte(requests)) || normalized.Spec.GetDatabaseRequests()[0].GetId() != "primary" {
		t.Fatalf("database requests are missing or out of order: %s", normalized.JSON)
	}
	restored := new(ioriv1.ApplicationSpec)
	if err := protojson.Unmarshal(normalized.JSON, restored); err != nil || !proto.Equal(restored, normalized.Spec) {
		t.Fatalf("canonical revision lost the request on round trip: %v", err)
	}

	slices.Reverse(request.DatabaseRequests)
	reordered, err := NormalizeV1(request, Version4)
	if err != nil || !bytes.Equal(reordered.JSON, normalized.JSON) || reordered.Digest != normalized.Digest {
		t.Fatalf("request order affected canonical identity: %v", err)
	}
	request.DatabaseRequests[0].Id = "another-database"
	edited, err := NormalizeV1(request, Version4)
	if err != nil || edited.Digest == normalized.Digest || edited.ComponentFingerprints["web"] != normalized.ComponentFingerprints["web"] {
		t.Fatalf("edited request did not change only the declaration identity: %v", err)
	}
}

func TestDatabaseRequestsRequireTheMatchingSchemaAndOffer(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int64
		edit    func(*ioriv1.ApplicationSpec)
		field   string
	}{
		{"v1 with request", Version3, func(s *ioriv1.ApplicationSpec) { s.SchemaVersion = "1" }, "/databaseRequests"},
		{"v2 with legacy rules", Version3, func(*ioriv1.ApplicationSpec) {}, "/schemaVersion"},
		{"v1 with request rules", Version4, func(s *ioriv1.ApplicationSpec) { s.SchemaVersion = "1" }, "/schemaVersion"},
		{"missing requests", Version4, func(s *ioriv1.ApplicationSpec) { s.DatabaseRequests = nil }, "/databaseRequests"},
		{"too many requests", Version4, func(s *ioriv1.ApplicationSpec) {
			s.DatabaseRequests = make([]*ioriv1.DatabaseRequest, MaxDatabaseRequests+1)
		}, "/databaseRequests"},
		{"invalid ID", Version4, func(s *ioriv1.ApplicationSpec) { s.DatabaseRequests[0].Id = "db/primary" }, "/databaseRequests/0/id"},
		{"duplicate ID", Version4, func(s *ioriv1.ApplicationSpec) {
			s.DatabaseRequests[1].Id = s.DatabaseRequests[0].Id
		}, "/databaseRequests/1/id"},
		{"unoffered class", Version4, func(s *ioriv1.ApplicationSpec) { s.DatabaseRequests[0].Class = "postgres-large" }, "/databaseRequests/0/class"},
		{"unknown protobuf field", Version4, func(s *ioriv1.ApplicationSpec) {
			s.DatabaseRequests[0].ProtoReflect().SetUnknown([]byte{0x18, 0x01})
		}, "/databaseRequests/0"},
		{"missing components", Version4, func(s *ioriv1.ApplicationSpec) { s.Components = nil }, "/components"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := databaseRequestSpec()
			tc.edit(request)
			_, err := NormalizeV1(request, tc.version)
			var violation *Violation
			if !errors.As(err, &violation) || violation.Field != tc.field {
				t.Fatalf("normalization got %v, want a violation on %s", err, tc.field)
			}
		})
	}
}

func databaseRequestSpec() *ioriv1.ApplicationSpec {
	return &ioriv1.ApplicationSpec{SchemaVersion: "2", Components: []*ioriv1.ComponentSpec{testWeb("web", nil)},
		DatabaseRequests: []*ioriv1.DatabaseRequest{
			{Id: "secondary", Class: DatabaseClassPostgresSmall},
			{Id: "primary", Class: DatabaseClassPostgresSmall},
		}}
}
