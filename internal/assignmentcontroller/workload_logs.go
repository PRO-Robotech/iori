// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func (c *Controller) reconcileInstallationWorkloadLogs(ctx context.Context, enrollment Enrollment, active snapshot) {
	if enrollment.reconcileWorkloadLogs == nil || (!enrollment.installationInitialWorkload && enrollment.installationJobCluster == "") || ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	confirm := func(ctx context.Context) error {
		_, err := c.readSameActiveRevision(ctx, enrollment, active)
		return err
	}
	p := active.pair
	if err := enrollment.reconcileWorkloadLogs(ctx, workloadfence.Pair{Generation: p.Generation, Revision: p.Revision, TargetsDigest: p.Digest}, confirm); err != nil {
		slog.DebugContext(ctx, "could not refresh application log ownership")
	}
}
