//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
)

func TestActiveDatabaseStatusTracksTheCurrentWriter(t *testing.T) {
	f := newNativeProviderSourceFixture(t)
	scope := f.session.Scope
	basis := dborderstatus.Basis{InstallationID: scope.InstallationID, Address: scope.Address, RequestID: "primary", Revision: 5}
	sessions, err := newActiveDatabaseWriterSessions(scope.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	register := func(reader dborderstatus.Reader) func() {
		t.Helper()
		stop, err := sessions.registerOwner(ctx, f.session, func(context.Context, dborderowner.Key) (dborderbridge.NativePublicationObservation, error) {
			return dborderbridge.NativePublicationObservation{}, dborderowner.ErrUnavailable
		}, nil, nil, reader)
		if err != nil {
			t.Fatal(err)
		}
		return stop
	}
	denied := func(b dborderstatus.Basis) {
		t.Helper()
		if got, err := sessions.databaseStatus(ctx, b); err == nil || got != (dborderstatus.Observation{}) {
			t.Fatal("returned an unauthorized database status")
		}
	}
	denied(basis)
	stop := register(nil)
	denied(basis)
	stop()
	ready := func() dborderstatus.Observation {
		now := time.Now().UTC()
		return dborderstatus.Observation{Basis: basis, Reason: dborderstatus.PostgreSQLReady, ObservedAt: now, FreshUntil: now.Add(15 * time.Second), SQLReachable: true}
	}
	for _, test := range []string{"wrong revision", "no SQL", "stale", "future", "unknown reason", "failed read"} {
		t.Run(test, func(t *testing.T) {
			stop := register(func(context.Context, dborderstatus.Basis) (dborderstatus.Observation, error) {
				v := ready()
				switch test {
				case "wrong revision":
					v.Basis.Revision++
				case "no SQL":
					v.SQLReachable = false
				case "stale":
					v.ObservedAt = v.ObservedAt.Add(-time.Second)
				case "future":
					v.ObservedAt = v.ObservedAt.Add(time.Second)
				case "unknown reason":
					v.Reason = "unknown"
				case "failed read":
					return v, dborderowner.ErrUnavailable
				}
				return v, nil
			})
			defer stop()
			denied(basis)
		})
	}
	var calls int
	stop = register(func(context.Context, dborderstatus.Basis) (dborderstatus.Observation, error) {
		calls++
		return ready(), nil
	})
	foreign := basis
	foreign.Address.AccountID = "other"
	denied(foreign)
	got, err := sessions.databaseStatus(ctx, basis)
	if err != nil || calls != 1 || !got.SQLReachable || got.Basis != basis || time.Until(got.FreshUntil) > dborderowner.DatabaseProviderProbeLifetime {
		t.Fatalf("invalid scoped observation: %+v, %v, calls=%d", got, err, calls)
	}
	stop()
	entered := make(chan struct{})
	stop = register(func(read context.Context, _ dborderstatus.Basis) (dborderstatus.Observation, error) {
		close(entered)
		<-read.Done()
		return ready(), nil
	})
	done := make(chan error, 1)
	go func() {
		v, err := sessions.databaseStatus(ctx, basis)
		if v != (dborderstatus.Observation{}) {
			err = errors.New("stale observation returned")
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	stop()
	if err := <-done; !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("withdrawal did not discard the in-flight probe: %v", err)
	}
	denied(basis)
}
