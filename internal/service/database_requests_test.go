// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type databaseOrderAuthority struct {
	access.Authority
	check func(context.Context, access.Actor, string, string) (bool, error)
}

func (a databaseOrderAuthority) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	return a.check(ctx, actor, object, relation)
}

func TestDatabaseRequestsRequireOfferAndKanameOnlyToAppend(t *testing.T) {
	actor := access.Actor{SubjectID: "user:writer", ClientID: "iori", AccountID: "account"}
	address := store.Address{AccountID: "account", ProjectID: "project", ApplicationID: "app", EnvironmentID: "env"}
	current := &store.Snapshot{Revision: 2, NormalizationVersion: spec.Version4,
		Spec: []byte(`{"schemaVersion":"2","databaseRequests":[{"id":"primary","class":"postgres-small"}]}`)}
	primary := &ioriv1.DatabaseRequest{Id: "primary", Class: spec.DatabaseClassPostgresSmall}
	reporting := &ioriv1.DatabaseRequest{Id: "reporting", Class: spec.DatabaseClassPostgresSmall}
	replacement := &ioriv1.DatabaseRequest{Id: "primary", Class: "other-class"}
	for _, test := range []struct {
		name     string
		current  *store.Snapshot
		orders   []*ioriv1.DatabaseRequest
		offer    bool
		allowed  bool
		authErr  error
		calls    int
		code     codes.Code
		conflict bool
	}{
		{name: "legacy without orders"},
		{name: "grant without offer", orders: []*ioriv1.DatabaseRequest{primary}, allowed: true, code: codes.PermissionDenied},
		{name: "offer without grant", orders: []*ioriv1.DatabaseRequest{primary}, offer: true, calls: 1, code: codes.PermissionDenied},
		{name: "Kaname unavailable", orders: []*ioriv1.DatabaseRequest{primary}, offer: true, authErr: access.ErrUnavailable, calls: 1, code: codes.Unavailable},
		{name: "expired actor", orders: []*ioriv1.DatabaseRequest{primary}, offer: true, authErr: access.ErrUnauthenticated, calls: 1, code: codes.Unauthenticated},
		{name: "several offered orders one check", orders: []*ioriv1.DatabaseRequest{primary, reporting}, offer: true, allowed: true, calls: 1},
		{name: "preserve after withdrawal", current: current, orders: []*ioriv1.DatabaseRequest{primary}},
		{name: "append with offer and grant", current: current, orders: []*ioriv1.DatabaseRequest{primary, reporting}, offer: true, allowed: true, calls: 1},
		{name: "drop all orders", current: current, code: codes.Unknown, conflict: true},
		{name: "replace an existing class", current: current, orders: []*ioriv1.DatabaseRequest{replacement, reporting}, code: codes.Unknown, conflict: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			checked := 0
			service := &Service{
				authority: databaseOrderAuthority{check: func(ctx context.Context, actual access.Actor, object, relation string) (bool, error) {
					checked++
					if ctx != t.Context() || actual != actor || object != "iori_environment:"+address.EnvironmentID || relation != "v_requestdatabase" {
						t.Fatalf("database request authority received the wrong actor or target: %v, %s, %s", actual, object, relation)
					}
					return test.allowed, test.authErr
				}},
				rules: SpecRules{OffersDatabase: func(target store.Address, class string) bool {
					if target != address || class != spec.DatabaseClassPostgresSmall {
						t.Fatalf("checked the wrong database offer: %v %q", target, class)
					}
					return test.offer
				}},
			}
			err := service.authorizeDatabaseRequests(t.Context(), actor, address, test.current, test.orders)
			if checked != test.calls || status.Code(err) != test.code || errors.Is(err, store.ErrDatabaseRequestsImmutable) != test.conflict {
				t.Fatalf("got %v and %d checks, want %s, %d checks and conflict=%t", err, checked, test.code, test.calls, test.conflict)
			}
		})
	}
}
