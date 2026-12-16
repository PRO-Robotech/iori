// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

var errTransport = errors.New("private data echoed by transport")

type testKV struct {
	mu                   sync.Mutex
	metadata             Metadata
	record               Record
	metadataErr          error
	dataErr              error
	firstMetadataMissing bool
	loseWriteResponse    bool
	ackWithoutWrite      bool
	readFailsAfterCreate bool
	acknowledgeOtherData bool
	metadataReads        int
	createAttempts       int
	commits              int
	beforeCreate         func()
}

func (kv *testKV) Metadata(_ context.Context, _ Key) (Metadata, error) {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	kv.metadataReads++
	if kv.firstMetadataMissing && kv.metadataReads == 1 {
		return Metadata{}, ErrNotFound
	}
	if kv.metadataErr != nil {
		return Metadata{}, kv.metadataErr
	}
	return kv.metadata, nil
}

func (kv *testKV) Read(_ context.Context, _ Key) (Record, error) {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	if kv.readFailsAfterCreate && kv.commits > 0 {
		return Record{}, errTransport
	}
	if kv.dataErr != nil {
		return Record{}, kv.dataErr
	}
	return Record{Version: kv.record.Version, Value: bytes.Clone(kv.record.Value)}, nil
}

func (kv *testKV) Create(_ context.Context, _ Key, value []byte) error {
	if kv.beforeCreate != nil {
		kv.beforeCreate()
	}
	kv.mu.Lock()
	defer kv.mu.Unlock()
	kv.createAttempts++
	if !errors.Is(kv.metadataErr, ErrNotFound) || !errors.Is(kv.dataErr, ErrNotFound) {
		return errTransport
	}
	if kv.ackWithoutWrite {
		return nil
	}
	kv.commits++
	kv.metadata = Metadata{CurrentVersion: 1}
	if kv.acknowledgeOtherData {
		value = testRaw32()
	}
	kv.record = Record{Version: 1, Value: bytes.Clone(value)}
	kv.metadataErr, kv.dataErr = nil, nil
	if kv.loseWriteResponse {
		return errTransport
	}
	return nil
}

func emptyKV() *testKV {
	return &testKV{metadataErr: ErrNotFound, dataErr: ErrNotFound}
}

func testRaw32() []byte {
	return base64.StdEncoding.AppendEncode(nil, bytes.Repeat([]byte{0x9a}, 32))
}

func TestCatalogInitializeAndReuse(t *testing.T) {
	tests := []struct {
		key  Key
		path string
		hex  bool
	}{
		{IoriPreconditions, "prt-iori/preconditions/v1", false},
		{IoriCursors, "prt-iori/cursors/v1", false},
		{IoriVaultDigests, "prt-iori/vault-digests/v1", false},
		{IoriCLISession, "prt-iori/cli-session/v1", false},
		{IoriVaultRouteBody, "prt-iori/vault-route-body/v1", false},
		{KanameJWKSEncryption, "prt-kaname/jwks-encryption/v1", true},
		{KanameSecondFactorEncryption, "prt-kaname/second-factor-encryption/v1", true},
		{KanameMailCodes, "prt-kaname/mail-codes/v1", false},
		{EnvoyOIDCHMAC, "prt-envoy/envoy-oidc/v1", false},
	}
	for _, tt := range tests {
		t.Run(string(tt.key), func(t *testing.T) {
			if path, ok := tt.key.Path(); !ok || path != tt.path {
				t.Fatalf("wrong catalog path: %q", path)
			}
			kv := emptyKV()
			if err := Ensure(t.Context(), kv, tt.key, ModeBootstrap); err != nil {
				t.Fatal(err)
			}
			saved := bytes.Clone(kv.record.Value)
			var decoded []byte
			var err error
			if tt.hex {
				decoded, err = hex.AppendDecode(nil, saved)
				if !bytes.Equal(saved, bytes.ToLower(saved)) {
					t.Fatal("stored hex is not lowercase")
				}
			} else {
				decoded, err = base64.StdEncoding.Strict().AppendDecode(nil, saved)
			}
			if err != nil || len(decoded) != 32 {
				t.Fatal("stored value is not the expected 32-byte key encoding")
			}
			for _, mode := range []Mode{ModeBootstrap, ModeVerify} {
				if err := Ensure(t.Context(), kv, tt.key, mode); err != nil {
					t.Fatal(err)
				}
			}
			if kv.createAttempts != 1 || kv.commits != 1 || !bytes.Equal(kv.record.Value, saved) {
				t.Fatal("restart overwrote an initialized key")
			}
		})
	}
}

func TestUnusableStateNeverPermitsCreate(t *testing.T) {
	live := Metadata{CurrentVersion: 1}
	missing := Record{}
	healthy := Record{Version: 1, Value: testRaw32()}
	tests := []struct {
		name        string
		metadata    Metadata
		metadataErr error
		record      Record
		dataErr     error
	}{
		{"metadata unreachable", Metadata{}, errTransport, missing, ErrNotFound},
		{"data unreachable", Metadata{}, ErrNotFound, missing, errTransport},
		{"soft deletion", Metadata{CurrentVersion: 1, Deleted: true}, nil, missing, ErrNotFound},
		{"destruction", Metadata{CurrentVersion: 1, Destroyed: true}, nil, missing, ErrNotFound},
		{"existing metadata with no version", Metadata{}, nil, missing, ErrNotFound},
		{"later metadata version with old data", Metadata{CurrentVersion: 2}, nil, healthy, nil},
		{"later data version", live, nil, Record{Version: 2, Value: testRaw32()}, nil},
		{"data absent under live metadata", live, nil, missing, ErrNotFound},
		{"data present without metadata", Metadata{}, ErrNotFound, healthy, nil},
		{"wrong base64 size", live, nil, Record{Version: 1, Value: []byte("YQ==")}, nil},
		{"corrupt base64 padding", live, nil, Record{Version: 1, Value: bytes.Repeat([]byte{'A'}, 44)}, nil},
		{"corrupt base64 alphabet", live, nil, Record{Version: 1, Value: []byte("!" + string(testRaw32()[1:]))}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kv := &testKV{metadata: tt.metadata, metadataErr: tt.metadataErr, record: tt.record, dataErr: tt.dataErr}
			err := Ensure(t.Context(), kv, IoriCursors, ModeBootstrap)
			if err == nil || strings.Contains(err.Error(), errTransport.Error()) {
				t.Fatal("unusable KV state must fail without disclosing transport data")
			}
			if kv.createAttempts != 0 {
				t.Fatal("attempted to initialize an unverified KV path")
			}
		})
	}
}

func TestRejectNonCanonicalKanameData(t *testing.T) {
	for _, char := range []byte{'G', 'A'} {
		kv := &testKV{
			metadata: Metadata{CurrentVersion: 1},
			record:   Record{Version: 1, Value: bytes.Repeat([]byte{char}, 64)},
		}
		if err := Ensure(t.Context(), kv, KanameJWKSEncryption, ModeVerify); err == nil {
			t.Fatal("non-canonical Kaname value passed verification")
		}
	}
}

func TestNoAccessOutsideBootstrapContract(t *testing.T) {
	kv := emptyKV()
	if err := Ensure(t.Context(), kv, Key("../cursors"), ModeBootstrap); err == nil || kv.metadataReads != 0 {
		t.Fatal("unknown key must be rejected before accessing OpenBao")
	}
	if err := Ensure(t.Context(), kv, IoriCursors, 0); err == nil || kv.metadataReads != 0 {
		t.Fatal("unset mode must be rejected before accessing OpenBao")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Ensure(ctx, kv, IoriCursors, ModeBootstrap); !errors.Is(err, context.Canceled) || kv.metadataReads != 0 {
		t.Fatal("cancelled initialization accessed OpenBao")
	}
	if err := Ensure(t.Context(), kv, IoriCursors, ModeVerify); !errors.Is(err, ErrNotFound) || kv.createAttempts != 0 {
		t.Fatal("a restart with empty OpenBao must fail without writing")
	}
}

func TestDataAppearsAfterInitialMetadataRead(t *testing.T) {
	kv := &testKV{
		metadata:             Metadata{CurrentVersion: 1},
		record:               Record{Version: 1, Value: testRaw32()},
		firstMetadataMissing: true,
	}
	if err := Ensure(t.Context(), kv, EnvoyOIDCHMAC, ModeBootstrap); err != nil {
		t.Fatal(err)
	}
	if kv.metadataReads != 2 || kv.createAttempts != 0 {
		t.Fatal("must verify metadata and adopt the concurrent create")
	}
}

func TestLostWriteResponseRequiresReadback(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		kv := emptyKV()
		kv.loseWriteResponse = true
		kv.readFailsAfterCreate = unavailable
		err := Ensure(t.Context(), kv, IoriCLISession, ModeBootstrap)
		if unavailable != (err != nil) {
			t.Fatal("lost create is successful only with an independent readback")
		}
		if err != nil && strings.Contains(err.Error(), errTransport.Error()) {
			t.Fatal("readback exposed untrusted transport diagnostics")
		}
		saved := bytes.Clone(kv.record.Value)
		kv.readFailsAfterCreate = false
		if err := Ensure(t.Context(), kv, IoriCLISession, ModeBootstrap); err != nil {
			t.Fatal(err)
		}
		if kv.createAttempts != 1 || !bytes.Equal(kv.record.Value, saved) {
			t.Fatal("retry after a lost response replaced the committed material")
		}
	}
}

func TestAcknowledgedCreateRequiresMatchingData(t *testing.T) {
	kv := emptyKV()
	kv.ackWithoutWrite = true
	if err := Ensure(t.Context(), kv, IoriCLISession, ModeBootstrap); err == nil || kv.createAttempts != 1 {
		t.Fatal("success without persisted data must fail without another write")
	}
	kv = emptyKV()
	kv.acknowledgeOtherData = true
	if err := Ensure(t.Context(), kv, IoriCLISession, ModeBootstrap); err == nil || kv.createAttempts != 1 {
		t.Fatal("success with different persisted data must fail without another write")
	}
}

func TestConcurrentInitializeCommitsOneKey(t *testing.T) {
	kv := emptyKV()
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	kv.beforeCreate = func() {
		arrived <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- Ensure(ctx, kv, IoriCursors, ModeBootstrap) }()
	}
	for range 2 {
		select {
		case <-arrived:
		case <-ctx.Done():
			t.Fatal("both initializers must reach the CAS create")
		}
	}
	close(release)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if kv.createAttempts != 2 || kv.commits != 1 {
		t.Fatal("concurrent initializers must commit exactly one key")
	}
}
