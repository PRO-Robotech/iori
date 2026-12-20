// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package platformsecrets initializes and verifies the platform key catalog in
// OpenBao KV v2. The initializer does not deliver key material to consumers.
package platformsecrets

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	keySize        = 32
	initialVersion = 1
)

// ErrNotFound represents a confirmed absent key on the provisioned KV v2 mount.
// Unsupported routes, tombstones, permission failures and malformed replies
// must not be reported as ErrNotFound.
var ErrNotFound = errors.New("OpenBao KV key absent")

// Record is the latest KV v2 data read. Value is a newly allocated buffer
// owned by the caller. It holds the ASCII contents of the KV data.value field.
type Record struct {
	Version uint64
	Value   []byte
}

// Metadata describes the current version. Deleted includes any non-empty
// deletion timestamp, even when the deletion is scheduled for the future.
type Metadata struct {
	CurrentVersion uint64
	Deleted        bool
	Destroyed      bool
}

// Store operates only on the fixed catalog under Mount. Read and Metadata use
// the same authoritative OpenBao mount. Metadata must check that the latest
// version entry is present in the KV metadata. Create must use options.cas=0
// and store the ASCII buffer as a JSON string under data.value.
type Store interface {
	Read(context.Context, Key) (Record, error)
	Metadata(context.Context, Key) (Metadata, error)
	Create(context.Context, Key, []byte) error
}

// Mode must be selected by the installation lifecycle outside this package.
type Mode uint8

const (
	// ModeBootstrap requires independent, durable evidence that this deployment
	// is starting for the first time. Protect this one-time authorization with
	// installation state that survives KV loss, and close it before exposing
	// the keys to consumers. An empty KV or a missing local file cannot grant
	// bootstrap authorization.
	ModeBootstrap Mode = iota + 1
	// ModeVerify is for all subsequent starts, including after OpenBao restore.
	// Missing keys are fatal and require recovery from the original storage.
	ModeVerify
)

// Ensure verifies that a key exists. In ModeBootstrap it may first create the
// key by CAS and verifies persisted data before returning success. Each path
// represents one application key version and must have exactly KV version 1.
func Ensure(ctx context.Context, store Store, key Key, mode Mode) error {
	if _, ok := key.Path(); !ok || key == IoriD5LeasePublic {
		return errors.New("unknown platform key")
	}
	if store == nil || (mode != ModeBootstrap && mode != ModeVerify) {
		return errors.New("invalid platform key initialization settings")
	}
	ready, err := readCurrent(ctx, store, key, nil)
	if err != nil {
		return fmt.Errorf("platform key %s: %w", key, err)
	}
	if ready {
		return nil
	}
	if mode == ModeVerify {
		return fmt.Errorf("platform key %s: %w", key, ErrNotFound)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	value, err := Generate(key)
	if err != nil {
		return err
	}
	defer clear(value)
	writeErr := store.Create(ctx, key, value)
	// A losing writer and a lost write response both require the same readback.
	// Keep the write error out of the returned error because its body may echo
	// the key. No further create is attempted within this invocation.
	var expected []byte
	if writeErr == nil {
		expected = value
	}
	ready, err = readCurrent(ctx, store, key, expected)
	if err != nil {
		return fmt.Errorf("platform key %s: could not verify CAS create: %w", key, err)
	}
	if !ready {
		if writeErr != nil {
			return fmt.Errorf("platform key %s: CAS create failed and key is absent", key)
		}
		return fmt.Errorf("platform key %s: key is absent after CAS create", key)
	}
	return nil
}

// Generate returns a new key in the catalog encoding. The caller must clear
// the value and prove first-use eligibility before writing it.
func Generate(key Key) ([]byte, error) {
	if _, ok := key.Path(); !ok || key == IoriD5LeasePublic {
		return nil, errors.New("invalid platform key generation target")
	}
	var raw [keySize]byte
	defer clear(raw[:])
	rand.Read(raw[:])
	if key.usesHex() {
		return hex.AppendEncode(nil, raw[:]), nil
	}
	return base64.StdEncoding.AppendEncode(nil, raw[:]), nil
}

func readCurrent(ctx context.Context, store Store, key Key, expected []byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	metadata, metadataErr := store.Metadata(ctx, key)
	metadataAbsent := errors.Is(metadataErr, ErrNotFound)
	if !metadataAbsent {
		if metadataErr != nil {
			return false, errors.New("KV key metadata unavailable")
		}
		if err := checkMetadata(metadata); err != nil {
			return false, err
		}
	}
	record, err := store.Read(ctx, key)
	defer clear(record.Value)
	if errors.Is(err, ErrNotFound) {
		if metadataAbsent {
			return false, nil
		}
		return false, errors.New("KV key data missing for existing metadata")
	}
	if err != nil {
		return false, errors.New("KV key data unavailable")
	}
	if record.Version != initialVersion || !validValue(key, record.Value) {
		return false, errors.New("invalid KV key version or encoding")
	}
	if expected != nil && subtle.ConstantTimeCompare(expected, record.Value) != 1 {
		return false, errors.New("KV key differs from the acknowledged create")
	}
	if metadataAbsent {
		// A concurrent creator may have committed between the first two reads.
		metadata, err = store.Metadata(ctx, key)
		if err != nil {
			return false, errors.New("KV key metadata unavailable after data read")
		}
		if err := checkMetadata(metadata); err != nil {
			return false, err
		}
	}
	return true, nil
}

func checkMetadata(metadata Metadata) error {
	if metadata.Deleted || metadata.Destroyed {
		return errors.New("KV key version is deleted, scheduled for deletion, or destroyed")
	}
	if metadata.CurrentVersion != initialVersion {
		return errors.New("unexpected KV key metadata version")
	}
	return nil
}

// Kaname consumes lowercase hex. Iori and Envoy consume 32 raw bytes, stored
// in OpenBao as standard padded base64 for the injector to decode.
func validValue(key Key, value []byte) bool {
	if key.usesHex() {
		if len(value) != hex.EncodedLen(keySize) {
			return false
		}
		for _, ch := range value {
			if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
				return false
			}
		}
		return true
	}
	if len(value) != base64.StdEncoding.EncodedLen(keySize) || value[len(value)-1] != '=' {
		return false
	}
	var decoded [keySize + 1]byte
	defer clear(decoded[:])
	n, err := base64.StdEncoding.Strict().Decode(decoded[:], value)
	return err == nil && n == keySize
}
