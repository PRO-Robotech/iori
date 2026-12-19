// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestNativeProviderObservationUsesBothLiveAuthorities(t *testing.T) {
	pin := databaseidentity.OpenBaoEnrollment{
		Generation: "00000000-0000-4000-8000-000000000002", NamespaceID: "provider", MountAccessor: "kv_provider",
	}
	started := time.Now()
	cnpgUntil := started.Add(time.Second)
	baoUntil := started.Add(2 * time.Second)
	checkCNPG := func(ctx context.Context) (time.Time, error) { return cnpgUntil, ctx.Err() }
	attestBao := func(ctx context.Context) (dbordereffect.OpenBaoCurrentSource, error) {
		return dbordereffect.OpenBaoCurrentSource{Enrollment: pin, MeasuredAt: time.Now(), ExpiresAt: baoUntil}, ctx.Err()
	}
	if got, err := readCurrentNativeProvider(t.Context(), checkCNPG, attestBao); err != nil || got.Enrollment != pin || !got.ValidUntil.Equal(cnpgUntil) {
		t.Fatalf("expected the exact live enrollment clipped to CNPG: %+v, %v", got, err)
	}
	for _, tc := range []struct {
		name  string
		check func(context.Context) (time.Time, error)
		bao   func(context.Context) (dbordereffect.OpenBaoCurrentSource, error)
	}{
		{"CNPG unavailable", func(context.Context) (time.Time, error) {
			return time.Time{}, dborderowner.ErrUnavailable
		}, attestBao},
		{"OpenBao unavailable", checkCNPG, func(context.Context) (dbordereffect.OpenBaoCurrentSource, error) {
			return dbordereffect.OpenBaoCurrentSource{}, dborderowner.ErrUnavailable
		}},
		{"old OpenBao observation", checkCNPG, func(context.Context) (dbordereffect.OpenBaoCurrentSource, error) {
			return dbordereffect.OpenBaoCurrentSource{Enrollment: pin, MeasuredAt: started.Add(-time.Second), ExpiresAt: baoUntil}, nil
		}},
		{"expired CNPG check", func(context.Context) (time.Time, error) {
			return started.Add(-time.Second), nil
		}, attestBao},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readCurrentNativeProvider(t.Context(), tc.check, tc.bao)
			if !errors.Is(err, dborderowner.ErrUnavailable) || got != (NativeDatabaseProviderObservation{}) {
				t.Fatalf("accepted incomplete provider observation: %+v, %v", got, err)
			}
		})
	}
}
