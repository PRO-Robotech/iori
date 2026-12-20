// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

type openBaoInitialWrite struct {
	timeout time.Duration
	reader  *OpenBaoBindingEnrollmentReader
	attest  func(context.Context, OpenBaoAuditSource) (OpenBaoCurrentSource, error)
}

// BindOpenBaoInitialWrite pairs the local V2 broker and token issuer. The
// longer exchange covers the WAL dispatch and the audit clock window. Each
// mint, consume and send still requires its own live enrollment evidence.
func BindOpenBaoInitialWrite(broker *OpenBaoBrokerConfig, issuer *OpenBaoBindingNativeIssuerConfig,
	reader *OpenBaoBindingEnrollmentReader, attest func(context.Context, OpenBaoAuditSource) (OpenBaoCurrentSource, error), timeout time.Duration,
) error {
	if broker == nil || issuer == nil || reader == nil || reader.client == nil || attest == nil || broker.initialWrite != nil || issuer.initialWrite != nil {
		return dborderowner.ErrInvalid
	}
	config := reader.cfg
	skew := broker.AuditClock.AuditClockUncertainty
	if !issuer.EnvironmentScoped || !issuer.ScalarTokenCreate || !config.EnvironmentScoped ||
		issuer.Scope != config.Scope || broker.Scope != config.Scope || issuer.Audit != config.Audit || broker.AuditClock.Source != config.Audit ||
		issuer.ServerSPKISHA256 != config.ServerSPKISHA256 || broker.ServerSPKISHA256 != config.ServerSPKISHA256 ||
		issuer.VaultPathPrefix != config.VaultPathPrefix || broker.VaultPathPrefix != config.VaultPathPrefix ||
		issuer.Generation != config.Generation || issuer.VerifyEnrollment == nil || issuer.ClockUncertainty != skew ||
		!broker.AuditClock.valid(broker.Vault) || timeout <= minimumOpenBaoInitialWriteTime(skew) || timeout > maxOpenBaoBindingTTL ||
		issuer.TokenTTL <= 5*skew {
		return dborderowner.ErrInvalid
	}
	guard := &openBaoInitialWrite{timeout: timeout, reader: reader, attest: attest}
	broker.initialWrite, issuer.initialWrite = guard, guard
	return nil
}

func minimumOpenBaoInitialWriteTime(skew time.Duration) time.Duration {
	// The broker reserves twice the skew on each side of dispatch. The issuer
	// accounts for clock uncertainty at mint and expiry and uses whole seconds.
	return 6*skew + time.Second
}

func (g *openBaoInitialWrite) read(ctx context.Context, claim OpenBaoBindingClaim) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, g.reader.cfg.Timeout)
	defer cancel()
	started := time.Now()
	deadline, _ := ctx.Deadline()
	source := g.reader.cfg.Audit
	group, check := errgroup.WithContext(ctx)
	var lease OpenBaoBindingEnrollmentLease
	group.Go(func() (err error) {
		lease, err = g.reader.readLease(check, OpenBaoBindingIssuanceQuery{Claim: claim, Source: source})
		return err
	})
	var audit OpenBaoCurrentSource
	group.Go(func() (err error) {
		audit, err = g.attest(check, source)
		return err
	})
	if err := group.Wait(); err != nil {
		return time.Time{}, err
	}
	until := earlierOpenBaoTime(deadline, earlierOpenBaoTime(lease.ValidUntil, audit.ExpiresAt))
	if ctx.Err() != nil || !time.Now().Before(until) || audit.Audit != source || audit.ServerSPKI != lease.ServerSPKISHA256 ||
		audit.Enrollment != openBaoScopedEnrollment(source, lease.Generation) || !freshOpenBaoCurrentProof(audit.MeasuredAt, audit.ExpiresAt, started) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return until, nil
}
