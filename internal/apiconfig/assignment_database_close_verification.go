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
	Database Database                      `json:"database"`
	Proof    AssignmentDatabaseDecisionPin `json:"proof"`
}

func (c assignmentDatabaseCloseVerification) bind(owner *dborderbridge.NativeOwnerConfig, wal store.WALAuthority, reservedPaths ...string) error {
	if owner == nil || owner.Proof.Checks.Close != nil || wal == nil || !owner.Registry.EnvironmentScoped ||
		!distinctAssignmentDatabaseFiles(reservedPaths, c.Database.DSNFile, c.Proof.PublicKeyFile) ||
		!validMaterialPath(c.Database.CAFile) || c.Database.CAFile == c.Database.DSNFile || c.Database.CAFile == c.Proof.PublicKeyFile {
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
		database, err := c.Database.Load()
		if err != nil {
			return false, time.Time{}, dborderowner.ErrUnavailable
		}
		checker, err := dborderbridge.OpenNativeCloseVerifier(ctx, database, wal, settings, pin)
		if err != nil {
			return false, time.Time{}, err
		}
		defer checker.Close()
		return checker.Check(ctx, order)
	}
	return nil
}
