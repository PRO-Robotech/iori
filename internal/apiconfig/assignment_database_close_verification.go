// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

// The exact close decision must come from the separately enrolled operator.
// These files let the writer verify it and read the journal using a read-only
// SQL identity. They never enable issuance of an operator decision.
type assignmentDatabaseCloseVerification struct {
	SQL   AssignmentDatabaseQualificationSQLConfig `json:"sql"`
	Proof AssignmentDatabaseDecisionPin            `json:"proof"`
}

func (c assignmentDatabaseCloseVerification) bind(owner *dborderbridge.NativeOwnerConfig, registry dborderbridge.InstallationRegistry,
	binding dborderbridge.InstallationScopeBinding, wal store.WALAuthority, reservedPaths ...string) error {
	if owner == nil || owner.Proof.Checks.Close != nil || wal == nil || !owner.Registry.EnvironmentScoped ||
		!c.SQL.valid() || registry.Targets == nil || owner.Registry.Scope != binding.Scope ||
		binding.ClusterID != registry.ClusterID || binding.Scope.InstallationID != registry.InstallationID ||
		!distinctAssignmentDatabaseFiles(reservedPaths, c.SQL.Directory.DSNFile, c.SQL.Connection.DSNFile, c.Proof.PublicKeyFile) ||
		c.SQL.Connection.CAFile == c.Proof.PublicKeyFile || c.SQL.Directory.CAFile == c.Proof.PublicKeyFile {
		return dborderowner.ErrInvalid
	}
	pin, err := c.Proof.load()
	if err != nil {
		return err
	}
	pins, err := assignmentDatabaseDecisionPins(owner, dborderproof.CloseRole, pin)
	if err != nil {
		return err
	}
	settings := owner.OrderProofSettings()
	owner.Proof.Keys = pins
	owner.Proof.Checks.Close = func(ctx context.Context, order dborderowner.EffectOrder) (bool, time.Time, error) {
		if ctx == nil || ctx.Err() != nil {
			return false, time.Time{}, dborderowner.ErrUnavailable
		}
		if order.Key.Scope != settings.Scope {
			return false, time.Time{}, nil
		}
		// A close proof is unusual. Open the protected reader for each check
		// so neither the credential nor the order read can outlive it.
		if !time.Now().Before(binding.ExpiresAt) {
			return false, time.Time{}, dborderowner.ErrUnavailable
		}
		ctx, cancel := context.WithDeadline(ctx, binding.ExpiresAt)
		defer cancel()
		database, current, err := c.SQL.open(ctx, registry, settings.Scope, wal)
		if err != nil {
			return false, time.Time{}, err
		}
		if !binding.CoversLease(current) {
			return false, time.Time{}, dborderowner.ErrDenied
		}
		checker, err := dborderbridge.OpenNativeCloseVerifier(ctx, database, wal, settings, pin)
		if err != nil {
			return false, time.Time{}, err
		}
		defer checker.Close()
		confirmed, until, err := checker.Check(ctx, order)
		if err != nil || !confirmed {
			return false, time.Time{}, err
		}
		if _, err := registry.ReadBoundTarget(ctx, binding); err != nil {
			return false, time.Time{}, err
		}
		if until.After(binding.ExpiresAt) {
			until = binding.ExpiresAt
		}
		if ctx.Err() != nil || !time.Now().Before(until) {
			return false, time.Time{}, dborderowner.ErrUnavailable
		}
		return true, until, nil
	}
	return nil
}
