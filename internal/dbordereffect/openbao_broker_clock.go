// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenBaoAuditClockPolicy is the installed timing contract for one audit source.
// AuditClockUncertainty must match the observer. MaxAuditEarly and MaxAuditLate
// bound how far the native audit clock and timestamp precision can diverge
// from the broker's wall sample advanced by monotonic elapsed time.
// MaxSendToAudit includes the interval from the broker's final window check
// through creation of the native request audit timestamp. It requires an
// independently enforced bound on that interval. An HTTP client deadline only
// bounds the client's work.
type OpenBaoAuditClockPolicy struct {
	Source                OpenBaoAuditSource
	AuditClockUncertainty time.Duration
	MaxAuditEarly         time.Duration
	MaxAuditLate          time.Duration
	MaxSendToAudit        time.Duration
}

type OpenBaoAuditClockQuery struct {
	Scope  dborderowner.Scope
	Policy OpenBaoAuditClockPolicy
}

// OpenBaoAuditClockProof attests current compliance with the exact enrolled
// bounds through ExpiresAt. MeasuredAt and ExpiresAt are in the broker's clock.
type OpenBaoAuditClockProof struct {
	Query      OpenBaoAuditClockQuery
	MeasuredAt time.Time
	ExpiresAt  time.Time
}

func (p OpenBaoAuditClockPolicy) valid(endpoint vaultkv.Endpoint) bool {
	if p.Source.Vault != endpoint || !validOpenBaoBindingAudit(p.Source) || p.MaxSendToAudit <= 0 {
		return false
	}
	// Values beyond the maximum native lease cannot provide a usable bound.
	for _, duration := range []time.Duration{p.AuditClockUncertainty, p.MaxAuditEarly, p.MaxAuditLate, p.MaxSendToAudit} {
		if duration < 0 || duration > maxOpenBaoBindingTTL {
			return false
		}
	}
	return true
}

func (b *OpenBaoBroker) auditClockDeadline(ctx context.Context) (time.Time, error) {
	query := OpenBaoAuditClockQuery{Scope: b.config.Scope, Policy: b.config.AuditClock}
	started := time.Now()
	proof, err := b.config.AttestAuditClock(ctx, query)
	now := time.Now()
	if err != nil || ctx.Err() != nil || proof.Query != query || !freshMaterialRead(proof.MeasuredAt, started, now) ||
		!now.Before(proof.ExpiresAt) || proof.ExpiresAt.After(proof.MeasuredAt.Add(maxOpenBaoBindingTTL)) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	return proof.ExpiresAt, nil
}

type openBaoAuditSendWindow struct {
	earliest, latest time.Time
}

func (p OpenBaoAuditClockPolicy) latestSend(deadline time.Time) time.Time {
	return deadline.Add(-(p.AuditClockUncertainty + p.MaxAuditLate + p.MaxSendToAudit))
}

func (p OpenBaoAuditClockPolicy) sendWindow(sample, consumed, deadline time.Time) openBaoAuditSendWindow {
	// Translate the absolute bounds once. Both times then use the sample's
	// monotonic clock for the wait and final comparison.
	wall := sample.Round(0)
	lower := consumed.Add(p.AuditClockUncertainty + p.MaxAuditEarly).Sub(wall)
	latest := p.latestSend(deadline)
	// A deadline from the local context or attestor can also carry a
	// monotonic bound. Keep its tighter limit if wall time moved.
	upper := min(latest.Sub(wall), latest.Sub(sample))
	return openBaoAuditSendWindow{earliest: sample.Add(max(0, lower)), latest: sample.Add(upper)}
}

func (w openBaoAuditSendWindow) wait(ctx context.Context) bool {
	if ctx.Err() != nil || !w.earliest.Before(w.latest) || !time.Now().Before(w.latest) {
		return false
	}
	if delay := time.Until(w.earliest); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
		}
	}
	now := time.Now()
	return ctx.Err() == nil && !now.Before(w.earliest) && now.Before(w.latest)
}
