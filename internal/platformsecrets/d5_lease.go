// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
)

// EnsureD5LeaseKeyWithAgent returns only the confirmed public key. The caller
// selects bootstrap using the durable application installation reservation.
func EnsureD5LeaseKeyWithAgent(ctx context.Context, mode Mode) (string, error) {
	store := newAgentStore(agentSocket)
	defer store.client.CloseIdleConnections()
	return ensureD5LeaseKey(ctx, store, mode)
}

func ensureD5LeaseKey(ctx context.Context, store Store, mode Mode) (string, error) {
	if mode != ModeBootstrap && mode != ModeVerify {
		return "", errors.New("invalid D5 lease key initialization mode")
	}
	publicExists, err := readCurrent(ctx, store, IoriD5LeasePublic, nil)
	if err != nil {
		return "", err
	}
	seedMode := mode
	if publicExists {
		seedMode = ModeVerify
	}
	if err := Ensure(ctx, store, IoriD5LeaseSeed, seedMode); err != nil {
		return "", err
	}
	record, err := store.Read(ctx, IoriD5LeaseSeed)
	defer clear(record.Value)
	if err != nil || record.Version != initialVersion || !validValue(IoriD5LeaseSeed, record.Value) {
		return "", errors.New("D5 lease seed unavailable after confirmation")
	}
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(record.Value)))
	defer clear(raw)
	n, err := base64.StdEncoding.Strict().Decode(raw, record.Value)
	if err != nil || n != ed25519.SeedSize || ([ed25519.SeedSize]byte)(raw[:n]) == ([ed25519.SeedSize]byte{}) {
		return "", errors.New("invalid D5 lease signing seed")
	}
	private := ed25519.NewKeyFromSeed(raw[:n])
	defer clear(private)
	public := private.Public().(ed25519.PublicKey)
	want := base64.StdEncoding.AppendEncode(nil, public)
	present, err := readCurrent(ctx, store, IoriD5LeasePublic, want)
	if err != nil {
		return "", err
	}
	if !present && mode == ModeBootstrap && !publicExists {
		// Confirm the same derived value after any CAS result, including a
		// lost response or a concurrent publisher of the same public key.
		_ = store.Create(ctx, IoriD5LeasePublic, want)
		present, err = readCurrent(ctx, store, IoriD5LeasePublic, want)
	}
	if err != nil || !present {
		return "", errors.New("D5 lease signing public key is unavailable or mismatched")
	}
	return base64.RawURLEncoding.EncodeToString(public), nil
}
