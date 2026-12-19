// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameregistry

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NewDatabaseRegistration returns a read-only predicate for the external
// database owner. Each decision reads the live native child and checks its
// registration version, four ancestors and model pin.
func NewDatabaseRegistration(reader Reader, pin ModelPin, timeout time.Duration) (func(context.Context, store.Address, string, time.Time) (bool, error), error) {
	a, err := newSnapshotReader(reader, pin, timeout)
	if err != nil {
		return nil, err
	}
	return a.checkDatabase, nil
}

// NewDatabaseEnvironmentRegistration checks the reservation known to the
// authenticated API before an initial spec or workload assignment exists.
func NewDatabaseEnvironmentRegistration(reader Reader, pin ModelPin, timeout time.Duration) (func(context.Context, store.Address, time.Time) (bool, error), error) {
	a, err := newSnapshotReader(reader, pin, timeout)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, address store.Address, version time.Time) (bool, error) {
		q, ok := scopedQuery("environment", address, "")
		if ctx == nil || !ok || !registrationversion.Valid(version) {
			return false, unavailable()
		}
		q.SourceVersion = registrationversion.Format(version)
		result, err := a.read(ctx, q)
		if err != nil || result.Outcome != Confirmed {
			return false, err
		}
		if result.Snapshot.ObservedAt.Before(version) {
			return false, unavailable()
		}
		return true, nil
	}, nil
}

func (a *Adapter) checkDatabase(ctx context.Context, address store.Address, source string, stamp time.Time) (bool, error) {
	q, ok := scopedQuery("database", address, source)
	if ctx == nil || !ok || !databaseidentity.ValidSourceID(source) || databaseidentity.RegisteredVersion(stamp) == "" {
		return false, unavailable()
	}
	q.SourceVersion = registrationversion.Format(stamp)
	result, err := a.read(ctx, q)
	if err != nil || result.Outcome != Confirmed {
		return false, err
	}
	if result.Snapshot.ObservedAt.Before(stamp) {
		return false, unavailable()
	}
	return true, nil
}
