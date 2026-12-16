// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestProtectedHumanReadEnrolledBeforeProjection(t *testing.T) {
	for _, tc := range []struct {
		purpose    vaultkv.Purpose
		relations  []string
		expectHead bool
	}{
		{vaultkv.PurposeRead, []string{"v_readconfig", "v_readconfigvalues"}, true},
		{vaultkv.PurposeReference, []string{"v_writespec", "v_useconfig"}, false},
	} {
		t.Run(string(tc.purpose), func(t *testing.T) {
			f := newProtectedExecutorFixture(t, tc.purpose)
			roster := &humanReadProjectionFixture{executor: f}
			f.executor.humanProjectionReads = roster
			request := f.operation.Request
			actor := request.Access.Actor
			f.executor.humanProjectionPrimaryClientID = actor.ClientID

			f.deniedHumanRelation = tc.relations[len(tc.relations)-1]
			ctx, finish := f.bind()
			reply, err := f.executor.Execute(ctx, f.operation)
			finish()
			if !errors.Is(err, vaultkv.ErrPermissionDenied) || reply.StatusCode != 0 || roster.recorded != nil || slices.Contains(f.calls, "projection") {
				t.Fatalf("actor without exact grant reached the projection: %d, %v, %v", reply.StatusCode, err, f.calls)
			}

			f.calls, f.humanReadDecisions, f.deniedHumanRelation = nil, nil, ""
			f.projectionErr = vaultkv.ErrUnavailable
			f.operation.Request.AttemptID = uuid.NewString()
			ctx, finish = f.bind()
			reply, err = f.executor.Execute(ctx, f.operation)
			finish()
			if !errors.Is(err, vaultkv.ErrUnavailable) || reply.StatusCode != 0 || roster.recorded == nil {
				t.Fatalf("first authorized read should retain its scope before pending projection: %d, %v, %v", reply.StatusCode, err, f.calls)
			}
			want := store.VaultHumanProjectionRead{
				Scope: store.VaultHumanProjectionScope{Address: f.item.Address, SubjectID: actor.SubjectID}, PrimaryClientID: actor.ClientID,
				Kind: f.item.Kind, ItemID: f.item.ID, Version: f.item.Version, RegistrationSource: request.Access.RegistrationSourceVersion,
				RequireHead: tc.expectHead,
			}
			if *roster.recorded != want || roster.writes != 1 || slices.Contains(f.calls, "dispatch") ||
				slices.Index(f.calls, "retain-read") >= slices.Index(f.calls, "projection") {
				t.Fatalf("first request retained the wrong scope or used an unready policy: %+v, %v", roster.recorded, f.calls)
			}
			var got []string
			for _, decision := range f.humanReadDecisions {
				got = append(got, decision.Relation)
			}
			if !slices.Equal(got, tc.relations) {
				t.Fatalf("authorized wrong exact scope: %+v", f.humanReadDecisions)
			}
			f.projectionErr = nil
			f.operation.Request.AttemptID = uuid.NewString()
			ctx, finish = f.bind()
			defer finish()
			if reply, err := f.executor.Execute(ctx, f.operation); err != nil || reply.StatusCode != http.StatusOK || roster.writes != 1 {
				t.Fatalf("same human could not retry after ACL applied: %d, %v, %v", reply.StatusCode, err, f.calls)
			}
		})
	}
}

func TestProtectedHumanReadDoesNotEnrollForeignOrUnconfirmedScope(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*protectedExecutorFixture)
		err    error
	}{
		{"foreign account", func(f *protectedExecutorFixture) {
			f.operation.Request.Access.Actor.AccountID = "foreign-account"
			f.proof.token.Actor.AccountID = "foreign-account"
		}, vaultkv.ErrInvalid},
		{"WAL unavailable", func(f *protectedExecutorFixture) { f.snapshotErr = store.ErrWALUnavailable }, vaultkv.ErrUnavailable},
		{"inactive resource", func(f *protectedExecutorFixture) { f.registered = false }, vaultkv.ErrPermissionDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProtectedExecutorFixture(t, vaultkv.PurposeRead)
			roster := &humanReadProjectionFixture{executor: f}
			f.executor.humanProjectionReads = roster
			f.executor.humanProjectionPrimaryClientID = f.operation.Request.Access.Actor.ClientID
			tc.change(f)
			ctx, finish := f.bind()
			defer finish()
			if reply, err := f.executor.Execute(ctx, f.operation); reply.StatusCode != 0 || !errors.Is(err, tc.err) ||
				roster.recorded != nil || slices.Contains(f.calls, "projection") {
				t.Fatalf("unconfirmed or foreign actor enrolled: %d, %v, %v", reply.StatusCode, err, f.calls)
			}
		})
	}
}

type humanReadProjectionFixture struct {
	executor *protectedExecutorFixture
	recorded *store.VaultHumanProjectionRead
	writes   int
}

func (f *humanReadProjectionFixture) ReadVaultHumanProjectionScope(_ context.Context, client string, scope store.VaultHumanProjectionScope) (bool, error) {
	f.executor.calls = append(f.executor.calls, "check-read-roster")
	return f.recorded != nil && f.recorded.PrimaryClientID == client && f.recorded.Scope == scope, nil
}
func (f *humanReadProjectionFixture) RecordVaultHumanProjectionRead(_ context.Context, request store.VaultHumanProjectionRead) error {
	f.executor.calls = append(f.executor.calls, "retain-read")
	f.recorded = &request
	f.writes++
	return nil
}
