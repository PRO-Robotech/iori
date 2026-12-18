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

// Count the KV operations requested by both Pods with no retries. The Agent
// transport tests separately check the HTTP methods, paths and CAS envelope.
type platformKeyJobStore struct {
	values                   map[platformsecrets.Key][]byte
	metadata, reads, creates int
}

func (s *platformKeyJobStore) Metadata(_ context.Context, key platformsecrets.Key) (platformsecrets.Metadata, error) {
	s.metadata++
	if _, ok := s.values[key]; !ok {
		return platformsecrets.Metadata{}, platformsecrets.ErrNotFound
	}
	return platformsecrets.Metadata{CurrentVersion: 1}, nil
}

func (s *platformKeyJobStore) Read(_ context.Context, key platformsecrets.Key) (platformsecrets.Record, error) {
	s.reads++
	value, ok := s.values[key]
	if !ok {
		return platformsecrets.Record{}, platformsecrets.ErrNotFound
	}
	return platformsecrets.Record{Version: 1, Value: bytes.Clone(value)}, nil
}

func (s *platformKeyJobStore) Create(_ context.Context, key platformsecrets.Key, value []byte) error {
	s.creates++
	if _, ok := s.values[key]; ok {
		return errors.New("duplicate platform key creation")
	}
	s.values[key] = bytes.Clone(value)
	return nil
}

func TestPlatformKeyJobFirstInstallAndReuse(t *testing.T) {
	for _, consumer := range FoundationConsumers() {
		t.Run(consumer.Initializer.Namespace, func(t *testing.T) {
			fixture := newPlatformKeyFixture(t, consumer)
			store := &platformKeyJobStore{values: make(map[platformsecrets.Key][]byte)}
			runPod := func() error {
				api := fixture.api()
				if err := api.waitForPlatformKeyConsumer(t.Context(), consumer.Reader, testEnvoyHMACImage); err != nil {
					return err
				}
				return fixture.run(t.Context(), func(ctx context.Context, key platformsecrets.Key, mode platformsecrets.Mode) error {
					return platformsecrets.Ensure(ctx, store, key, mode)
				})
			}
			type calls struct{ metadata, data, create, deployment, state, patch int }
			totals := func() calls {
				return calls{store.metadata, store.reads, store.creates, fixture.deploymentGets, fixture.gets, fixture.patches}
			}
			n := len(consumer.Keys)
			for pod, want := range []calls{
				{3*n + 1, 3*n + 1, n, n + 2, n + 2, 1}, // First Pod generates and verifies the set.
				{4*n + 1, 4*n + 1, n, n + 4, n + 4, 1}, // Second Pod only reads.
				{5*n + 1, 5*n + 1, n, n + 6, n + 6, 1}, // Restart with the same reservation.
			} {
				if err := runPod(); err != nil {
					t.Fatal(err)
				}
				if got := totals(); got != want || len(store.values) != n || !fixture.state.Immutable {
					t.Fatalf("after Pod %d got %+v, want %+v and %d keys with a sealed reservation", pod+1, got, want, n)
				}
			}

			// Even the last key disappearing after an otherwise healthy startup
			// probe must not turn verification back into initialization.
			delete(store.values, consumer.Keys[n-1])
			if err := runPod(); err == nil || store.creates != n || fixture.patches != 1 || len(store.values) != n-1 {
				t.Fatal("loss after bootstrap must fail without replacing any key or republishing state")
			}
		})
	}
}
