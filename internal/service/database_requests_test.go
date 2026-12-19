// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"testing"
	"time"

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
	const rpc = ioriv1.EnvironmentService_ValidateSpec_FullMethodName
	for _, test := range []struct {
		name         string
		current      *store.Snapshot
		orders       []*ioriv1.DatabaseRequest
		offer        bool
		allowed      bool
		authErr      error
		offerErr     error
		expired      bool
		revoked      bool
		withoutOwner bool
		calls        int
		offerCalls   int
		code         codes.Code
		conflict     bool
	}{
		{name: "legacy without orders"},
		{name: "grant without owner", orders: []*ioriv1.DatabaseRequest{primary}, allowed: true, withoutOwner: true, code: codes.PermissionDenied},
		{name: "grant without offer", orders: []*ioriv1.DatabaseRequest{primary}, allowed: true, calls: 1, offerCalls: 1, code: codes.PermissionDenied},
		{name: "offer without grant", orders: []*ioriv1.DatabaseRequest{primary}, offer: true, calls: 1, code: codes.PermissionDenied},
		{name: "Kaname unavailable", orders: []*ioriv1.DatabaseRequest{primary}, offer: true, authErr: access.ErrUnavailable, calls: 1, code: codes.Unavailable},
		{name: "expired actor", orders: []*ioriv1.DatabaseRequest{primary}, offer: true, authErr: access.ErrUnauthenticated, calls: 1, code: codes.Unauthenticated},
		{name: "provider unavailable", orders: []*ioriv1.DatabaseRequest{primary}, allowed: true, offerErr: access.ErrUnavailable, calls: 1, offerCalls: 1, code: codes.Unavailable},
		{name: "provider offer expired", orders: []*ioriv1.DatabaseRequest{primary}, offer: true, allowed: true, expired: true, calls: 2, offerCalls: 1, code: codes.Unavailable},
		{name: "grant revoked during check", orders: []*ioriv1.DatabaseRequest{primary}, offer: true, allowed: true, revoked: true, calls: 2, offerCalls: 1, code: codes.PermissionDenied},
		{name: "several offered orders use one provider proof", orders: []*ioriv1.DatabaseRequest{primary, reporting}, offer: true, allowed: true, calls: 2, offerCalls: 1},
		{name: "preserve after withdrawal", current: current, orders: []*ioriv1.DatabaseRequest{primary}},
		{name: "append with offer and grant", current: current, orders: []*ioriv1.DatabaseRequest{primary, reporting}, offer: true, allowed: true, calls: 2, offerCalls: 1},
		{name: "drop all orders", current: current, code: codes.Unknown, conflict: true},
		{name: "replace an existing class", current: current, orders: []*ioriv1.DatabaseRequest{replacement, reporting}, code: codes.Unknown, conflict: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			checked, offered := 0, 0
			service := &Service{
				authority: databaseOrderAuthority{check: func(ctx context.Context, actual access.Actor, object, relation string) (bool, error) {
					checked++
					if ctx != t.Context() || actual != actor || object != "iori_environment:"+address.EnvironmentID || relation != "v_requestdatabase" {
						t.Fatalf("database request authority received the wrong actor or target: %v, %s, %s", actual, object, relation)
					}
					return test.allowed && (!test.revoked || checked == 1), test.authErr
				}},
				rules: SpecRules{OffersDatabase: func(ctx context.Context, original access.Actor, target store.Address, version time.Time,
					method, class string,
				) (time.Time, error) {
					offered++
					if ctx != t.Context() || original != actor || target != address || !version.Equal(time.Unix(1700000000, 123000)) || method != rpc || class != spec.DatabaseClassPostgresSmall ||
						checked != 1 {
						t.Fatalf("checked the wrong database offer or called the owner before checking the grant: %v %q", target, class)
					}
					if !test.offer {
						return time.Time{}, test.offerErr
					}
					if test.expired {
						return time.Now().Add(-time.Second), nil
					}
					return time.Now().Add(time.Second), nil
				}},
			}
			if test.withoutOwner {
				service.rules.OffersDatabase = nil
			}
			until, err := service.authorizeDatabaseRequests(t.Context(), actor, store.Environment{Address: address, Confirmed: true, NativeSourceVersion: time.Unix(1700000000, 123000)}, rpc, test.current, test.orders)
			wantOffer := test.offer && test.code == codes.OK && test.offerCalls > 0
			if checked != test.calls || offered != test.offerCalls || (!until.IsZero()) != wantOffer ||
				status.Code(err) != test.code || errors.Is(err, store.ErrDatabaseRequestsImmutable) != test.conflict {
				t.Fatalf("got %v, %d grant checks and %d offer checks, want %s, %d grant checks, %d offer checks and conflict=%t",
					err, checked, offered, test.code, test.calls, test.offerCalls, test.conflict)
			}
		})
	}
}
