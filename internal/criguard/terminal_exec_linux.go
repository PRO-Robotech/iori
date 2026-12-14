// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// RecordTerminalContainerExec persists an observed init-group exit in the
// CREATE journal that supplied the hook's one-shot authorization.
func (g *Guard) RecordTerminalContainerExec(ctx context.Context, proof kubeobserve.TerminalContainerExec) error {
	if g == nil || g.cfg.ExecRuntimeClass == "" || g.ctx.Err() != nil || g.failed.Load() {
		return kubeobserve.ErrRuntimeUnavailable
	}
	if err := g.journal.RecordTerminalContainerExec(ctx, proof); err != nil {
		return err
	}
	if ctx.Err() != nil || g.ctx.Err() != nil || g.failed.Load() {
		return kubeobserve.ErrRuntimeUnavailable
	}
	return nil
}

// ReadTerminalContainerExec requires a healthy guard and its current runtime
// journal. The retained record survives removal of the attempt's CRI objects.
func (g *Guard) ReadTerminalContainerExec(ctx context.Context, key kubeobserve.ManifestBirthKey) (kubeobserve.TerminalContainerExec, error) {
	if g == nil || g.cfg.ExecRuntimeClass == "" || g.ctx.Err() != nil || g.failed.Load() {
		return kubeobserve.TerminalContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	proof, err := g.journal.ReadTerminalContainerExec(ctx, key)
	if ctx.Err() != nil || g.ctx.Err() != nil || g.failed.Load() {
		return kubeobserve.TerminalContainerExec{}, kubeobserve.ErrRuntimeUnavailable
	}
	return proof, err
}
