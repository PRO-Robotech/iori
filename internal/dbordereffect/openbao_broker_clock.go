// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenBaoAuditClockPolicy enrolls one audit source and its clock uncertainty.
// The bound must match the observer's bound for comparing actual audit and WAL
// timestamps. It includes offset, drift and timestamp precision. Zero requires
// a common trusted clock.
type OpenBaoAuditClockPolicy struct {
	Source                OpenBaoAuditSource
	AuditClockUncertainty time.Duration
}

func (p OpenBaoAuditClockPolicy) valid(endpoint vaultkv.Endpoint) bool {
	return p.Source.Vault == endpoint && validOpenBaoBindingAudit(p.Source) &&
		p.AuditClockUncertainty >= 0 && p.AuditClockUncertainty <= maxOpenBaoBindingTTL
}

func (p OpenBaoAuditClockPolicy) dispatchCutoff(ctx context.Context, expires time.Time) time.Time {
	deadline, _ := ctx.Deadline()
	return earlierOpenBaoTime(deadline, expires.Add(-2*p.AuditClockUncertainty))
}

// Leave room for clock offset and the observer's uncertainty interval on both
// sides of the WAL window. The timer controls only when the broker starts its
// call. The actual audit timestamp is checked independently after the request.
func (p OpenBaoAuditClockPolicy) waitAfterDispatch(ctx context.Context, consumed, expires time.Time) bool {
	sample := time.Now()
	wall := sample.Round(0)
	earliest := consumed.Round(0).Add(2 * p.AuditClockUncertainty)
	cutoff := p.dispatchCutoff(ctx, expires)
	delay := earliest.Sub(wall)
	remaining := min(cutoff.Sub(sample), cutoff.Sub(wall))
	if ctx.Err() != nil || max(0, delay) >= remaining {
		return false
	}
	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
		}
	}
	now := time.Now()
	return ctx.Err() == nil && now.Sub(sample) < remaining &&
		!now.Round(0).Before(earliest) && now.Round(0).Before(cutoff.Round(0))
}
