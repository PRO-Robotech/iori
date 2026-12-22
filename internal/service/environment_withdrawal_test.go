// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestWithdrawalPreparationRejectsUnverifiedProvenance(t *testing.T) {
	address := store.Address{
		AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000011", EnvironmentID: "ien-00000000000000021",
	}
	createdAt := time.Date(2026, time.December, 22, 12, 0, 0, 0, time.UTC)
	creator := store.Creator{SubjectID: "user:creator", SubjectKind: "user", ClientID: "client"}
	environment := store.Environment{
		Address: address, CreatedAt: createdAt, Confirmed: true, Creator: &creator, NativeSourceVersion: createdAt.Add(time.Second),
	}
	origin := store.EnvironmentReservation{RPC: store.CreateApplicationRPC, Creator: creator, CommittedAt: createdAt}
	target := &store.Snapshot{Revision: 1, Spec: []byte(`{"schemaVersion":"1","components":[{"componentId":"worker","kind":"worker"}]}`)}
	caller := attempt{actor: access.Actor{SubjectID: creator.SubjectID, ClientID: creator.ClientID, Level: 2}}

	for _, test := range []struct {
		name           string
		change         func(*withdrawalProvenanceFixture)
		want           codes.Code
		wantOriginRead bool
	}{
		{"missing creator", func(f *withdrawalProvenanceFixture) { f.env.Creator = nil }, codes.NotFound, false},
		{"different subject", func(f *withdrawalProvenanceFixture) { f.origin.Creator.SubjectID = "user:other" }, codes.Unavailable, true},
		{"different kind", func(f *withdrawalProvenanceFixture) { f.origin.Creator.SubjectKind = "service_account" }, codes.Unavailable, true},
		{"different client", func(f *withdrawalProvenanceFixture) { f.origin.Creator.ClientID = "other" }, codes.Unavailable, true},
		{"different commit time", func(f *withdrawalProvenanceFixture) { f.origin.CommittedAt = createdAt.Add(time.Microsecond) }, codes.Unavailable, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := &withdrawalProvenanceFixture{
				revisionStatusReadFixture: revisionStatusReadFixture{
					address: address, state: store.RevisionStatusState{
						Assignment: store.AssignmentState{Address: address, Current: target}, Target: target,
					},
				},
				env: environment, origin: origin,
			}
			test.change(fixture)
			svc := &Service{repo: fixture, authority: fixture, registration: fixture, statusReads: fixture,
				withdrawal: &environmentWithdrawal{repo: fixture}}
			intent, err := svc.prepareWithdrawal(t.Context(), caller, address, target.Revision)
			if intent != nil || status.Code(err) != test.want || fixture.originRead != test.wantOriginRead {
				t.Fatalf("prepare intent=%v err=%v origin read=%v", intent, err, fixture.originRead)
			}
		})
	}
}

type withdrawalProvenanceFixture struct {
	revisionStatusReadFixture
	EnvironmentWithdrawalRepository
	env        store.Environment
	origin     store.EnvironmentReservation
	originRead bool
}

func (f *withdrawalProvenanceFixture) Check(context.Context, access.Actor, string, string) (bool, error) {
	return true, nil
}

func (f *withdrawalProvenanceFixture) GetEnvironment(_ context.Context, id string) (store.Environment, error) {
	if id != f.address.EnvironmentID {
		return store.Environment{}, store.ErrNotFound
	}
	return f.env, nil
}

func (f *withdrawalProvenanceFixture) ReadEnvironmentReservation(_ context.Context, address store.Address) (store.EnvironmentReservation, error) {
	if address != f.address {
		return store.EnvironmentReservation{}, store.ErrNotFound
	}
	f.originRead = true
	return f.origin, nil
}
