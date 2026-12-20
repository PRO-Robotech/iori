// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

// Model independent metadata readback and CAS0 writes. A normal reconciliation
// has no reason to request key data.
type platformKeyReconcileStore struct {
	values                   map[platformsecrets.Key][]byte
	metadata, reads, creates int
}

func (s *platformKeyReconcileStore) Metadata(_ context.Context, key platformsecrets.Key) (platformsecrets.Metadata, error) {
	s.metadata++
	if _, ok := s.values[key]; !ok {
		return platformsecrets.Metadata{}, platformsecrets.ErrNotFound
	}
	return platformsecrets.Metadata{CurrentVersion: 1}, nil
}

func (s *platformKeyReconcileStore) Read(_ context.Context, key platformsecrets.Key) (platformsecrets.Record, error) {
	s.reads++
	value, ok := s.values[key]
	if !ok {
		return platformsecrets.Record{}, platformsecrets.ErrNotFound
	}
	return platformsecrets.Record{Version: 1, Value: bytes.Clone(value)}, nil
}

func (s *platformKeyReconcileStore) Create(_ context.Context, key platformsecrets.Key, value []byte) error {
	s.creates++
	if _, ok := s.values[key]; ok {
		return errors.New("duplicate platform key creation")
	}
	s.values[key] = bytes.Clone(value)
	return nil
}

func TestPlatformKeyReconciliationFirstInstallAndReuse(t *testing.T) {
	for _, consumer := range FoundationConsumers() {
		t.Run(consumer.Reader.Namespace, func(t *testing.T) {
			fixture := newPlatformKeyFixture(t, consumer)
			store := &platformKeyReconcileStore{values: make(map[platformsecrets.Key][]byte)}
			reconcile := func() error {
				return fixture.run(t.Context(), ensurePublicPlatformKey(store.Metadata, store.Create))
			}
			n := len(consumer.Keys)
			for pass, wantMetadata := range []int{3 * n, 4 * n, 5 * n} {
				if err := reconcile(); err != nil {
					t.Fatal(err)
				}
				if store.metadata != wantMetadata || store.reads != 0 || store.creates != n || fixture.patches != 1 ||
					len(store.values) != n || !fixture.state.Immutable {
					t.Fatalf("pass %d returned unexpected KV operations or key state", pass+1)
				}
			}

			// Even the last key disappearing after an otherwise healthy startup
			// probe must not turn verification back into initialization.
			delete(store.values, consumer.Keys[n-1])
			if err := reconcile(); err == nil || store.creates != n || fixture.patches != 1 || len(store.values) != n-1 {
				t.Fatal("loss after bootstrap must fail without replacing any key or republishing state")
			}
		})
	}
}
