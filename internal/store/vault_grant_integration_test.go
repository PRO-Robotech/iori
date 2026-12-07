// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"slices"
	"testing"
	"time"
)

func assertPendingVaultGrant(t *testing.T, repo *Store, intent *VaultIntent, registrationSource string, fingerprint VaultFingerprint) {
	t.Helper()
	grant, err := repo.ReadVaultGrantIntent(t.Context(), intent.Address, intent.Kind, intent.ItemID, intent.ID)
	if err != nil {
		t.Fatalf("read pending Vault grant intent: %v", err)
	}
	pending := grant.Pending
	if grant.State != VaultIntentPending || pending == nil || pending.State != VaultIntentPending ||
		pending.Address != intent.Address || pending.Kind != intent.Kind || pending.ItemID != intent.ItemID || pending.ID != intent.ID ||
		pending.Action != intent.Action || pending.Actor != intent.Actor || pending.OwnerAccountID != intent.OwnerAccountID ||
		pending.Nonce != intent.Nonce || pending.Path != intent.Path || pending.ExpectedVersion != intent.ExpectedVersion ||
		pending.Version != intent.Version || pending.SourceVersion != intent.SourceVersion ||
		pending.ReservedNow || !pending.CreatedAt.Equal(intent.CreatedAt) || !slices.Equal(pending.Keys, intent.Keys) ||
		grant.RegistrationSourceVersion != registrationSource || grant.Fingerprint != fingerprint {
		t.Fatal("grant read did not preserve the current durable intent and registration source")
	}
}

type pausedVaultGrantWAL struct {
	WALAuthority
	started chan struct{}
	resume  chan struct{}
}

func (w pausedVaultGrantWAL) Open(ctx context.Context, primary Primary) (WALApproval, error) {
	close(w.started)
	select {
	case <-ctx.Done():
		return WALApproval{}, ctx.Err()
	case <-w.resume:
		return w.WALAuthority.Open(ctx, primary)
	}
}

// pauseVaultGrantRead останавливает чтение после первого запроса к БД и до открытия WAL.
func pauseVaultGrantRead[T any](t *testing.T, repo *Store, read func(context.Context, *Store) (T, error)) func() (T, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	wal := pausedVaultGrantWAL{WALAuthority: repo.authority, started: make(chan struct{}), resume: make(chan struct{})}
	reader, err := New(repo.pool, wal)
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		value T
		err   error
	}
	finished := make(chan outcome, 1)
	go func() {
		value, err := read(ctx, reader)
		finished <- outcome{value, err}
	}()
	select {
	case <-wal.started:
	case result := <-finished:
		t.Fatalf("grant read ended before opening WAL authority: %v", result.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return func() (T, error) {
		defer cancel()
		close(wal.resume)
		select {
		case result := <-finished:
			return result.value, result.err
		case <-ctx.Done():
			var zero T
			return zero, ctx.Err()
		}
	}
}
