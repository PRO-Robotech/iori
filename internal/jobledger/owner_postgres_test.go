// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"testing"
)

func TestPostgresJobOwnerClosesDelayedLaunchAcrossPools(t *testing.T) {
	config, _ := postgresJobLedgerFixture(t)
	wal := new(postgresJobLedgerWAL)
	first := openPostgresJobLedger(t, config, wal)
	second := openPostgresJobLedger(t, config, wal)
	gate, fixture := postgresJobTestTicket("owner")
	backend := new(fixtureBackend)
	before, release := make(chan struct{}), make(chan struct{})
	backend.beforeCreate = func(ctx context.Context) error {
		close(before)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	old, err := NewOwner(gate.Scope, first, backend, fixtureAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	newOwner, err := NewOwner(gate.Scope, second, backend, fixtureAuthority{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := old.Close(ctx, gate); err != nil {
		t.Fatal(err)
	}
	opened, err := old.Open(ctx, gate)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := old.Start(ctx, opened, fixture.Key, fixture.DefinitionDigest)
		done <- err
	}()
	select {
	case <-before:
	case err := <-done:
		t.Fatalf("Job never reached dispatch: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	next := nextPostgresJobGate(gate)
	if _, err := newOwner.Close(ctx, next); err != nil {
		t.Fatal(err)
	}
	if _, err := newOwner.Open(ctx, next); !errors.Is(err, ErrDenied) {
		t.Fatalf("unresolved reservation opened the successor: %v", err)
	}
	sealed, err := newOwner.Seal(ctx, next, fixture.Key)
	if err != nil || sealed.State != Fenced || !sealed.FenceClaimed {
		t.Fatalf("expected durable suspended witness: %+v %v", sealed, err)
	}
	opened, err = newOwner.Open(ctx, next)
	if err != nil || !opened.Open {
		t.Fatalf("confirmed suspended witness did not permit opening: %+v %v", opened, err)
	}
	close(release)
	if err := <-done; !errors.Is(err, ErrStale) {
		t.Fatalf("delayed old caller received a result under the successor epoch: %v", err)
	}
	replay, err := newOwner.Start(ctx, opened, fixture.Key, fixture.DefinitionDigest)
	if err != nil || replay != sealed || backend.fences.Load() != 1 || backend.starts.Load() != 1 || wal.confirmed.Load() == 0 {
		t.Fatalf("successor did not recover the single durable result: %+v %v", replay, err)
	}
}
