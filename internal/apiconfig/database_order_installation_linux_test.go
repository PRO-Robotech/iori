//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/spec"
)

func TestNativeDatabaseInstallationOfferBeforeAssignment(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	scope := f.selection.Scope
	var registrar, cnpg, bao, lookup atomic.Int32
	var active atomic.Bool
	var fail atomic.Int32
	shortest := time.Now().UTC().Add(1500 * time.Millisecond)
	_, transport, _, _ := directoryWireTLS(t, func(provider NativeDatabaseProviderRuntime) http.Handler {
		provider.VaultAudience = f.session.VaultAudience
		cfg := NativeDatabaseInstallationDirectory{
			InstallationID: scope.InstallationID, Provider: provider,
			CheckCNPG: func(ctx context.Context, requested dborderowner.Scope) (time.Time, error) {
				cnpg.Add(1)
				if requested != scope || fail.Load() == 2 {
					return time.Time{}, dborderowner.ErrUnavailable
				}
				return shortest, ctx.Err()
			},
			CheckOpenBao: func(ctx context.Context) (time.Time, error) {
				bao.Add(1)
				if fail.Load() == 3 {
					return time.Now().Add(-time.Second), nil
				}
				return time.Now().Add(time.Minute), ctx.Err()
			},
			ResolveWriter: func(ctx context.Context, asked dborderowner.Scope) (dborderbridge.NativeDatabaseProviderProfileSession, error) {
				lookup.Add(1)
				if !active.Load() || asked != scope {
					return dborderbridge.NativeDatabaseProviderProfileSession{}, dborderowner.ErrNotFound
				}
				return f.session, ctx.Err()
			},
		}
		handler, err := cfg.handler(func(ctx context.Context) error {
			registrar.Add(1)
			if fail.Load() == 1 {
				return dborderowner.ErrUnavailable
			}
			return ctx.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
		return handler
	})
	ctx := t.Context()
	offer, err := NewDatabaseProviderProbeClient(scope, transport)
	if err != nil {
		t.Fatal(err)
	}
	read, err := newDatabaseProviderProfileClient(scope.InstallationID, transport)
	if err != nil {
		t.Fatal(err)
	}
	if until, err := offer(ctx, scope, spec.DatabaseClassPostgresSmall); err != nil || !until.Equal(shortest) ||
		registrar.Load() != 1 || cnpg.Load() != 1 || bao.Load() != 1 || lookup.Load() != 0 {
		t.Fatalf("first offer must use all three installation checks without looking up a writer: %v %v", until, err)
	}
	if _, err := read(ctx, f.selection); !errors.Is(err, dborderowner.ErrNotFound) || lookup.Load() != 1 {
		t.Fatal("an offer opened a writer or exposed a profile before assignment")
	}
	if until, err := offer(ctx, scope, "another-class"); err != nil || !until.IsZero() ||
		registrar.Load() != 1 || cnpg.Load() != 1 || bao.Load() != 1 {
		t.Fatal("an unknown class reached installation checks")
	}
	for _, fault := range []int32{1, 2, 3} {
		fail.Store(fault)
		if until, err := offer(ctx, scope, spec.DatabaseClassPostgresSmall); !until.IsZero() || !errors.Is(err, dborderowner.ErrUnavailable) {
			t.Fatalf("offer survived missing authority %d: %v %v", fault, until, err)
		}
	}
	fail.Store(0)
	if lookup.Load() != 1 {
		t.Fatal("offer consulted the scoped writer")
	}
	active.Store(true)
	profile, err := read(ctx, f.selection)
	if err != nil || lookup.Load() != 2 || profile.Enrollment != f.observation.Enrollment {
		t.Fatalf("assigned workload did not resolve its live writer: %v", err)
	}
}
