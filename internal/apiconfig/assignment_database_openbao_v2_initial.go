// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func (c assignmentOpenBaoV2InitialBinding) fact(ctx context.Context, query dbordereffect.OpenBaoBindingIssuanceQuery) (
	kindidentity.DatabaseInitialBindingConfirmation, error,
) {
	var none kindidentity.DatabaseInitialBindingConfirmation
	claim, intent := query.Claim, query.Claim.Request.Intent
	key := intent.Order.Key
	if ctx == nil || ctx.Err() != nil || query.Source != c.query.Audit || key.Scope != c.query.Scope ||
		claim.Target.Vault != c.query.Audit.Vault || intent.Operation != dborderowner.CreateBinding || !jwsv1.ValidJTI(claim.Request.RequestID) {
		return none, dborderowner.ErrDenied
	}
	started := time.Now()
	fact, err := c.config.ConfirmInitialBinding(ctx, key)
	now := time.Now()
	entry, assignment := fact.Enrollment, fact.Assignment
	if err != nil || ctx.Err() != nil || !assignment.ValidEnrollment(key.Scope, c.query.Generation, started, now) ||
		!jwsv1.ValidJTI(fact.WriterSessionID) {
		return none, dborderowner.ErrUnavailable
	}
	if databaseEnrollmentReportAuthorization(assignment) != databaseEnrollmentReportAuthorization(c.report.Assignment) ||
		entry.OpenBao != c.pin() || entry.Vault != claim.Target.Vault || entry.Binding != claim.Target.Binding ||
		entry.Order.Key != key || entry.Order.AttemptID != intent.Order.AttemptID || entry.Order.DecisionID != intent.Order.DecisionID {
		return none, dborderowner.ErrDenied
	}
	entry.Order.AcceptedAt = entry.Order.AcceptedAt.UTC()
	fact.Enrollment = entry
	return fact, nil
}

func (c assignmentOpenBaoV2InitialBinding) readLease(ctx context.Context, query dbordereffect.OpenBaoBindingIssuanceQuery) (
	dbordereffect.OpenBaoBindingEnrollmentLease, []byte, error,
) {
	var none dbordereffect.OpenBaoBindingEnrollmentLease
	before, err := c.fact(ctx, query)
	if err != nil {
		return none, nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, before.Assignment.ValidUntil)
	defer cancel()
	lease, proof, err := c.config.ReadLease(ctx, c.report, query)
	if err != nil || ctx.Err() != nil || !c.matchesLease(lease) || lease.Query != query || len(proof) == 0 {
		return none, nil, dborderowner.ErrUnavailable
	}
	if _, err := c.closeAuthority(ctx, query, before); err != nil {
		return none, nil, err
	}
	return lease, proof, nil
}

func (c assignmentOpenBaoV2InitialBinding) closeAuthority(ctx context.Context, query dbordereffect.OpenBaoBindingIssuanceQuery,
	before kindidentity.DatabaseInitialBindingConfirmation,
) (kindidentity.DatabaseInitialBindingConfirmation, error) {
	current, err := c.fact(ctx, query)
	if err != nil || current.WriterSessionID != before.WriterSessionID || current.Enrollment != before.Enrollment {
		return kindidentity.DatabaseInitialBindingConfirmation{}, dborderowner.ErrUnavailable
	}
	return current, nil
}

func (c assignmentOpenBaoV2InitialBinding) matchesLease(lease dbordereffect.OpenBaoBindingEnrollmentLease) bool {
	names, err := dbordereffect.DatabaseEnrollmentNames(c.query.Scope, c.query.Generation)
	name, nameErr := names.OrderName(lease.Query.Claim.Target.Binding.SourceID)
	return err == nil && nameErr == nil && lease.Query.Source == c.query.Audit && lease.Query.Claim.Target.Vault == c.query.Audit.Vault &&
		lease.Query.Claim.Request.Intent.Order.Key.Scope == c.query.Scope && lease.Generation == c.query.Generation &&
		lease.ServerSPKISHA256 == c.query.ServerSPKI && lease.Role == name && lease.Policy == name
}

func (c assignmentOpenBaoV2InitialBinding) credentials(ctx context.Context, query dbordereffect.OpenBaoBindingIssuanceQuery) (
	*kindidentity.BaoDatabaseInitialBindingCredentials, error,
) {
	first, err := c.fact(ctx, query)
	if err != nil {
		return nil, err
	}
	return kindidentity.NewBaoDatabaseInitialBindingCredentials(kindidentity.BaoDatabaseInitialBindingCredentialsConfig{
		Login: c.login, VaultPathPrefix: c.query.VaultPathPrefix,
		Confirm: func(ctx context.Context, key dborderowner.Key) (kindidentity.DatabaseInitialBindingConfirmation, error) {
			if key != first.Enrollment.Order.Key {
				return kindidentity.DatabaseInitialBindingConfirmation{}, dborderowner.ErrDenied
			}
			return c.closeAuthority(ctx, query, first)
		},
	}, first.Enrollment)
}

func (c assignmentOpenBaoV2InitialBinding) readCredential(ctx context.Context, lease dbordereffect.OpenBaoBindingEnrollmentLease, path string) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	var none dbordereffect.OpenBaoBindingNativeRequestCredential
	if !c.matchesLease(lease) {
		return none, dborderowner.ErrDenied
	}
	credentials, err := c.credentials(ctx, lease.Query)
	if err != nil {
		return none, err
	}
	return credentials.ReadCredential(ctx, lease, path)
}

func (c assignmentOpenBaoV2InitialBinding) create(ctx context.Context, native dbordereffect.OpenBaoBindingNativeEnrollment) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	credentials, err := c.credentials(ctx, native.Query)
	if err != nil {
		return dbordereffect.OpenBaoBindingNativeRequestCredential{}, err
	}
	return credentials.CreateCredential(ctx, native)
}

func (c assignmentOpenBaoV2InitialBinding) lookup(ctx context.Context, native dbordereffect.OpenBaoBindingNativeEnrollment) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	credentials, err := c.credentials(ctx, native.Query)
	if err != nil {
		return dbordereffect.OpenBaoBindingNativeRequestCredential{}, err
	}
	return credentials.LookupCredential(ctx, native)
}

func (c assignmentOpenBaoV2InitialBinding) confirmAudit(probe *dbordereffect.OpenBaoProviderProbe) func(context.Context,
	dbordereffect.OpenBaoBindingEnrollmentReadback,
) (time.Time, error) {
	return func(ctx context.Context, readback dbordereffect.OpenBaoBindingEnrollmentReadback) (time.Time, error) {
		lease := readback.Lease
		started := time.Now()
		if ctx == nil || ctx.Err() != nil || !c.matchesLease(lease) || readback.Enrollment != c.pin() ||
			readback.MeasuredAt.Before(lease.IssuedAt) || readback.MeasuredAt.After(started) || !started.Before(lease.ValidUntil) {
			return time.Time{}, dborderowner.ErrDenied
		}
		ctx, cancel := context.WithDeadline(ctx, lease.ValidUntil)
		defer cancel()
		attested, err := probe.AttestSource(ctx, c.query.Audit)
		if err != nil || attested.Enrollment != readback.Enrollment || attested.ServerSPKI != c.query.ServerSPKI || ctx.Err() != nil {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		if lease.ValidUntil.Before(attested.ExpiresAt) {
			return lease.ValidUntil, nil
		}
		return attested.ExpiresAt, nil
	}
}
