// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderstatus

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
)

type cnpgLogsRequestedKey struct{}

func WithCNPGLogs(ctx context.Context) context.Context {
	return context.WithValue(ctx, cnpgLogsRequestedKey{}, true)
}

func CNPGLogsRequested(ctx context.Context) bool {
	return ctx != nil && ctx.Value(cnpgLogsRequestedKey{}) == true
}

func ReadCNPGLogs(ctx context.Context, read Reader, basis Basis) (Observation, error) {
	if ctx == nil || ctx.Err() != nil || read == nil {
		return Observation{}, contract.ErrUnavailable
	}
	return read(WithCNPGLogs(ctx), basis)
}
