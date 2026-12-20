// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NativeCloseVerifier checks an externally authorized Close with the installed
// public pin and exact WAL-confirmed order readback. It has only the restricted
// qualification login. It issues no decision and cannot mutate the journal.
type NativeCloseVerifier struct {
	reader   *dborderowner.QualificationReader
	verifier *dborderproof.Verifier
}

// OrderProofSettings is the native owner's exact scope for decision proofs.
func (config NativeOwnerConfig) OrderProofSettings() dborderproof.Settings {
	cnpg := NativeCNPGOwnerConfig{Registry: config.Registry, Proof: config.Proof, ControllerID: config.ControllerID,
		CNPG: config.CNPG, OpenBaoPlan: config.OpenBao.Broker.BindingPlanConfig()}
	return cnpg.proofSettings()
}

// OpenNativeCloseVerifier opens the same scoped read-only role used by CNPG
// qualification. The close signer and its private key stay with the operator.
func OpenNativeCloseVerifier(ctx context.Context, database *pgxpool.Config, wal store.WALAuthority, settings dborderproof.Settings,
	key dborderproof.VerificationKey,
) (*NativeCloseVerifier, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	result := new(NativeCloseVerifier)
	verifier, err := dborderproof.NewVerifier(settings, map[dborderproof.Role]dborderproof.VerificationKey{dborderproof.CloseRole: key},
		dborderproof.Checks{Close: result.Check})
	if err != nil {
		return nil, err
	}
	reader, err := dborderowner.OpenQualificationReader(ctx, database, settings.Scope, wal)
	if err != nil {
		return nil, err
	}
	result.reader, result.verifier = reader, verifier
	return result, nil
}

func (v *NativeCloseVerifier) Close() { v.reader.Close() }

// Verify checks the signed role and fact before requesting any live order
// state. Already closed orders stay verifiable for recovery of the same fence.
func (v *NativeCloseVerifier) Verify(ctx context.Context, order dborderowner.EffectOrder, proof []byte) (dborderowner.ProofVerification, error) {
	if v == nil || v.verifier == nil {
		return dborderowner.ProofVerification{}, dborderowner.ErrUnavailable
	}
	return v.verifier.VerifyClose(ctx, order, proof)
}

// Check is suitable for the installed writer's dborderproof verifier. Its
// context deadline comes from the signed Close decision when verifying.
func (v *NativeCloseVerifier) Check(ctx context.Context, order dborderowner.EffectOrder) (bool, time.Time, error) {
	if ctx == nil || ctx.Err() != nil || v == nil || v.reader == nil {
		return false, time.Time{}, dborderowner.ErrUnavailable
	}
	until, bounded := ctx.Deadline()
	if !bounded || !time.Now().Before(until) {
		return false, time.Time{}, dborderowner.ErrUnavailable
	}
	state, err := v.reader.Read(ctx, order)
	switch {
	case errors.Is(err, dborderowner.ErrNotFound), errors.Is(err, dborderowner.ErrDenied), errors.Is(err, dborderowner.ErrInvalid):
		return false, time.Time{}, nil
	case err != nil || ctx.Err() != nil || !time.Now().Before(until):
		return false, time.Time{}, dborderowner.ErrUnavailable
	}
	found := state.Accepted
	if found.Key != order.Key || found.AttemptID != order.AttemptID || found.DecisionID != order.DecisionID {
		return false, time.Time{}, nil
	}
	return true, until, nil
}
