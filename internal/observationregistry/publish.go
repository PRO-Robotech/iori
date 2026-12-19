// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const maxPublishAttempts = 3

// Store is the read and conditional update port for one pinned ConfigMap.
type Store interface {
	Read(context.Context) (kubeobserve.ObservationRegistryRecord, error)
	CompareAndSwap(context.Context, kubeobserve.ObservationRegistryRecord, string) error
}

// Publish merges a verified observation into the durable registry. Confirm must
// recheck the same live assignment and observation immediately before each
// attempt to publish. Only a confirmed Kubernetes conflict is retryable.
func Publish(ctx context.Context, store Store, binding kubeobserve.ManagedHTTPSAccessLogBinding, confirm func(context.Context) error) error {
	if ctx == nil || store == nil || confirm == nil || !validDigest(binding.Digest) || !recordFor(binding).valid() {
		return ErrInvalid
	}
	var uid kubeobserve.UID
	seen := make(map[kubeobserve.ResourceVersion]struct{}, maxPublishAttempts)
	for range maxPublishAttempts {
		if err := ctx.Err(); err != nil {
			return err
		}
		record, err := store.Read(ctx)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !validUID(string(record.UID)) || (uid != "" && uid != record.UID) || record.ResourceVersion == "" {
			return kubeobserve.ErrInvalidResponse
		}
		if _, replayed := seen[record.ResourceVersion]; replayed {
			return kubeobserve.ErrInvalidResponse
		}
		uid = record.UID
		seen[record.ResourceVersion] = struct{}{}
		registry, err := Decode([]byte(record.JSON))
		if err != nil {
			return err
		}
		tenant, err := registry.TenantForVerified(binding)
		if err != nil {
			return err
		}
		next, err := registry.Upsert(binding, tenant)
		if err != nil {
			return err
		}
		if next == registry {
			return confirmObservation(ctx, confirm)
		}
		data, err := next.Encode()
		if err != nil {
			return err
		}
		if err := confirmObservation(ctx, confirm); err != nil {
			return err
		}
		err = store.CompareAndSwap(ctx, record, string(data))
		if canceled := ctx.Err(); canceled != nil {
			return canceled
		}
		if !errors.Is(err, kubeobserve.ErrObservationRegistryConflict) {
			return err
		}
	}
	return kubeobserve.ErrObservationRegistryConflict
}

func confirmObservation(ctx context.Context, confirm func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := confirm(ctx); err != nil {
		return err
	}
	return ctx.Err()
}
