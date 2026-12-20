// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

// ResolveQualificationLogin reads the separately enrolled qualification
// identity for a live assignment. The same assignment must still cover its
// original lease after the directory's WAL-confirmed scope lookup.
func (r InstallationRegistry) ResolveQualificationLogin(ctx context.Context, scope dborderowner.Scope,
	database *pgxpool.Config, wal store.WALAuthority,
) (InstallationScopeBinding, dborderowner.ScopeLogin, error) {
	var noBinding InstallationScopeBinding
	var noLogin dborderowner.ScopeLogin
	binding, err := r.observe(ctx, scope)
	if err != nil {
		return noBinding, noLogin, err
	}
	_, login, err := dborderowner.ResolveScopeQualification(ctx, database, scope, wal,
		func(ctx context.Context, asked dborderowner.Scope) (time.Time, error) {
			if asked != binding.Scope {
				return time.Time{}, dborderowner.ErrDenied
			}
			if _, err := r.ReadBoundTarget(ctx, binding); err != nil {
				return time.Time{}, err
			}
			return binding.ExpiresAt, nil
		})
	if err != nil {
		return noBinding, noLogin, err
	}
	return binding, login, nil
}
