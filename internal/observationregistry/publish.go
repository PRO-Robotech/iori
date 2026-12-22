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

// Publish merges a verified observation into the durable registry. A newer
// verified UID at the same HTTPRoute address supersedes the old binding for
// that exact managed scope in the same write. Confirm must recheck the live
// assignment and the exact observed Gateway and HTTPRoute identities before
// every attempt. Only a confirmed Kubernetes conflict is retryable.
func Publish(ctx context.Context, store Store, binding kubeobserve.ManagedHTTPSAccessLogBinding, confirm func(context.Context) error) error {
	if !validDigest(binding.Digest) || !recordFor(binding).valid() {
		return ErrInvalid
	}
	return publishRegistry(ctx, store, func(registry *Registry) (*Registry, error) {
		return registry.mergeVerified(binding)
	}, confirm)
}

func publishRegistry(ctx context.Context, store Store, merge func(*Registry) (*Registry, error), confirm func(context.Context) error) error {
	if confirm == nil {
		return ErrInvalid
	}
	return updateRegistry(ctx, store, func(_ kubeobserve.ObservationRegistryRecord, registry *Registry) (*Registry, error) {
		if !registry.writable() {
			return nil, ErrInvalid
		}
		next, err := merge(registry)
		if err != nil {
			return nil, err
		}
		return next, confirmObservation(ctx, confirm)
	})
}

func updateRegistry(ctx context.Context, store Store, prepare func(kubeobserve.ObservationRegistryRecord, *Registry) (*Registry, error)) error {
	if ctx == nil || store == nil {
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
		next, err := prepare(record, registry)
		if err != nil {
			return err
		}
		if next == registry {
			return ctx.Err()
		}
		data, err := next.Encode()
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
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

// mergeVerified prepares one candidate for a single CAS. A different live UID
// at the same Kubernetes name proves the previous route lifetime ended. Both
// transitions are validated locally before the caller verifies that live UID.
func (r *Registry) mergeVerified(binding kubeobserve.ManagedHTTPSAccessLogBinding) (*Registry, error) {
	tenant, err := r.TenantForVerified(binding)
	if err != nil {
		return nil, err
	}
	candidate := recordFor(binding)
	for digest, current := range r.data.Routes {
		if digest == binding.Digest || current.routeOwner != candidate.routeOwner {
			continue
		}
		if current.RouteUID == candidate.RouteUID {
			return nil, ErrConflict
		}
		if !candidate.Revision.advances(current.Revision) {
			return nil, ErrStale
		}
		// The validated snapshot has at most one active binding for this scope.
		retired, err := r.retireRoute(digest, current.RouteUID, kubeobserve.ManagedHTTPSRevision(current.Revision), false)
		if err != nil {
			return nil, err
		}
		return retired.Upsert(binding, tenant)
	}
	return r.Upsert(binding, tenant)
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
