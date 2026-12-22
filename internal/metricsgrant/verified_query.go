// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsgrant

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics/contract"
)

type verifiedQueryKey struct{}

// VerifyQuery binds a signature-verified proof to the Proxy's request context.
func VerifyQuery(ctx context.Context, raw string, trust Trust, public ed25519.PublicKey, now time.Time) (context.Context, Claims, bool) {
	if ctx == nil || ctx.Err() != nil {
		return ctx, Claims{}, false
	}
	c, ok := Verify(raw, trust, public, now)
	if !ok {
		return ctx, Claims{}, false
	}
	return context.WithValue(ctx, verifiedQueryKey{}, c), c, true
}

// VerifiedQueryTime returns the issuing time only for the matching, live proof.
// Callers still use local time for freshness checks on their own evidence.
func VerifiedQueryTime(ctx context.Context, env string, query contract.Query, now time.Time) (time.Time, bool) {
	if ctx == nil || ctx.Err() != nil {
		return time.Time{}, false
	}
	c, ok := ctx.Value(verifiedQueryKey{}).(Claims)
	if !ok || c.Target.EnvironmentID != env || c.Query != query || !c.validLifetime(now) {
		return time.Time{}, false
	}
	return time.UnixMilli(c.IssuedMS), true
}
