// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

type d5TestStore map[Key]*testKV

func (s d5TestStore) Metadata(ctx context.Context, key Key) (Metadata, error) {
	return s[key].Metadata(ctx, key)
}

func (s d5TestStore) Read(ctx context.Context, key Key) (Record, error) {
	return s[key].Read(ctx, key)
}

func (s d5TestStore) Create(ctx context.Context, key Key, value []byte) error {
	return s[key].Create(ctx, key, value)
}

func TestD5LeaseBootstrapRecoversLostResponsesAndKeepsThePin(t *testing.T) {
	seed, public := emptyKV(), emptyKV()
	seed.loseWriteResponse, public.loseWriteResponse = true, true
	store := d5TestStore{IoriD5LeaseSeed: seed, IoriD5LeasePublic: public}
	ctx := t.Context()
	pin, err := EnsureD5LeaseKey(ctx, store, ModeBootstrap)
	if err != nil || pin == "" {
		t.Fatalf("initialize after ambiguous responses: %v", err)
	}
	persisted, err := base64.StdEncoding.DecodeString(string(seed.record.Value))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(persisted)
	derived := ed25519.NewKeyFromSeed(persisted)
	defer clear(derived)
	if pin != base64.RawURLEncoding.EncodeToString(derived.Public().(ed25519.PublicKey)) {
		t.Fatal("the public record was derived from a different key")
	}
	for _, mode := range []Mode{ModeBootstrap, ModeVerify} {
		again, err := EnsureD5LeaseKey(ctx, store, mode)
		if err != nil || again != pin || seed.commits != 1 || public.commits != 1 {
			t.Fatalf("repeat replaced the signing key: %v", err)
		}
	}
	lost := emptyKV()
	store[IoriD5LeaseSeed] = lost
	if _, err := EnsureD5LeaseKey(ctx, store, ModeBootstrap); err == nil || lost.createAttempts != 0 {
		t.Fatal("a published pin allowed a missing private key to be replaced")
	}
	store[IoriD5LeaseSeed] = seed
	store[IoriD5LeasePublic] = lost
	if _, err := EnsureD5LeaseKey(ctx, store, ModeVerify); err == nil || lost.createAttempts != 0 {
		t.Fatal("verification recreated a missing publication")
	}
	again, err := EnsureD5LeaseKey(ctx, store, ModeBootstrap)
	if err != nil || again != pin || seed.commits != 1 || lost.commits != 1 {
		t.Fatalf("partial bootstrap did not publish the durable key: %v", err)
	}
	foreign, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	lost.record.Value = base64.StdEncoding.AppendEncode(nil, foreign)
	if _, err := EnsureD5LeaseKey(ctx, store, ModeBootstrap); err == nil || lost.createAttempts != 1 {
		t.Fatal("bootstrap succeeded with a mismatched public key record")
	}
}
