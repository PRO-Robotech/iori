// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package wirejson

import (
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseRequestsJSONRequiresSchemaTwo(t *testing.T) {
	shape := (*ioriv1.ReplaceSpecInput)(nil).ProtoReflect().Descriptor()
	for _, test := range []struct {
		name   string
		body   string
		reject bool
	}{
		{"legacy without orders", `{"spec":{"schemaVersion":"1"}}`, false},
		{"legacy explicit empty orders", `{"spec":{"schemaVersion":"1","databaseRequests":[]}}`, true},
		{"legacy orders before schema", `{"spec":{"databaseRequests":[],"schemaVersion":"1"}}`, true},
		{"new orders before schema", `{"spec":{"databaseRequests":[{"id":"primary","class":"postgres-small"}],"schemaVersion":"2"}}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := Validate([]byte(test.body), shape)
			if !test.reject {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("expected invalid body, got %v", err)
			}
			for _, detail := range status.Convert(err).Details() {
				if bad, ok := detail.(*errdetails.BadRequest); ok && len(bad.GetFieldViolations()) == 1 &&
					bad.GetFieldViolations()[0].GetField() == "/spec/databaseRequests" && bad.GetFieldViolations()[0].GetReason() == "UNKNOWN" {
					return
				}
			}
			t.Fatalf("missing databaseRequests violation: %v", err)
		})
	}
}
