// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseRequestsRequireEnrollmentOnlyToAppend(t *testing.T) {
	actor := access.Actor{SubjectID: "user:writer", ClientID: "iori"}
	address := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "app", EnvironmentID: "env"}
	current := &store.Snapshot{NormalizationVersion: spec.Version4,
		Spec: []byte(`{"schemaVersion":"2","databaseRequests":[{"id":"primary","class":"postgres-small"}]}`)}
	primary := &ioriv1.DatabaseRequest{Id: "primary", Class: spec.DatabaseClassPostgresSmall}
	reporting := &ioriv1.DatabaseRequest{Id: "reporting", Class: spec.DatabaseClassPostgresSmall}
	replacement := &ioriv1.DatabaseRequest{Id: "primary", Class: "other-class"}
	service := &Service{}
	for _, test := range []struct {
		name     string
		current  *store.Snapshot
		orders   []*ioriv1.DatabaseRequest
		code     codes.Code
		conflict bool
	}{
		{"legacy without orders", nil, nil, codes.OK, false},
		{"new order while disabled", nil, []*ioriv1.DatabaseRequest{primary}, codes.PermissionDenied, false},
		{"preserve after revocation", current, []*ioriv1.DatabaseRequest{primary}, codes.OK, false},
		{"append after revocation", current, []*ioriv1.DatabaseRequest{primary, reporting}, codes.PermissionDenied, false},
		{"drop all orders", current, nil, codes.Unknown, true},
		{"replace an existing class", current, []*ioriv1.DatabaseRequest{replacement, reporting}, codes.Unknown, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := service.checkDatabaseRequests(actor, address, test.current, test.orders)
			if status.Code(err) != test.code || errors.Is(err, store.ErrDatabaseRequestsImmutable) != test.conflict {
				t.Fatalf("got %v, want %s and conflict=%t", err, test.code, test.conflict)
			}
		})
	}
	service.rules.CanRequestDatabase = func(actual access.Actor, target store.Address, class string) bool {
		return actual == actor && target == address && class == spec.DatabaseClassPostgresSmall
	}
	if err := service.checkDatabaseRequests(actor, address, current, []*ioriv1.DatabaseRequest{primary, reporting}); err != nil {
		t.Fatalf("enrolled append: %v", err)
	}
}
