// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderstatus

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
)

type cnpgMetricsRequestedKey struct{}

// WithCNPGMetrics selects the optional native ownership proof on the
// existing status exchange.
func WithCNPGMetrics(ctx context.Context) context.Context {
	return context.WithValue(ctx, cnpgMetricsRequestedKey{}, true)
}

func CNPGMetricsRequested(ctx context.Context) bool {
	return ctx != nil && ctx.Value(cnpgMetricsRequestedKey{}) == true
}

// ReadCNPGMetrics reads the full scoped status, with ownership when the
// confirmed database has a current CNPG exporter and primary Pod.
func ReadCNPGMetrics(ctx context.Context, read Reader, basis Basis) (Observation, error) {
	if ctx == nil || ctx.Err() != nil || read == nil {
		return Observation{}, contract.ErrUnavailable
	}
	return read(WithCNPGMetrics(ctx), basis)
}
