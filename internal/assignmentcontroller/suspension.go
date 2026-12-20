// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type ordinarySuspensionReader interface {
	ReadWorkloadSuspension(context.Context, effectreadback.WorkloadSuspensionQuery) (time.Time, error)
}

func (c *Controller) collectSuspension(ctx context.Context, enrollment Enrollment, target *ioriv1.ControllerTarget,
	component *ioriv1.ComponentSpec,
) (time.Time, *ioriv1.ComponentObservation, error) {
	at := c.now().UTC().Truncate(time.Millisecond)
	row := &ioriv1.ComponentObservation{ComponentId: component.GetComponentId(), Kind: component.GetKind(), State: "pending"}
	if !enrollment.installationInitialWorkload || len(enrollment.OrdinaryStatus) != 1 || len(enrollment.Owners) != 1 {
		return at, row, errOrdinaryStatusEvidence
	}
	profile, owner := enrollment.OrdinaryStatus[0], enrollment.Owners[0]
	reader, ok := profile.Readback.(ordinarySuspensionReader)
	if !ok || profile.ComponentID != row.ComponentId || profile.EvidenceTargetID != owner.Target.TargetID ||
		enrollment.installationPair != (pair{Generation: target.GetTarget().GetGeneration(),
			Revision: target.GetTarget().GetRevision(), Digest: target.GetProtectedTargetsDigest()}) {
		return at, row, errOrdinaryStatusEvidence
	}
	p := enrollment.installationPair
	measured, err := reader.ReadWorkloadSuspension(ctx, effectreadback.WorkloadSuspensionQuery{
		InstallationID: owner.InstallationID, Target: owner.Target, ComponentID: row.ComponentId,
		Scope: statusevidence.Scope{Address: store.Address(enrollment.Address), AssignmentGeneration: p.Generation,
			SpecRevision: p.Revision, ProtectedTargetsDigest: p.Digest},
	})
	if errors.Is(err, effectreadback.ErrWorkloadSnapshotPending) {
		return at, row, nil
	}
	if err != nil {
		return at, row, err
	}
	if measured.Before(at.Add(-statusevidence.MaxFutureSkew)) || measured.After(c.now().Add(statusevidence.MaxFutureSkew)) || ctx.Err() != nil {
		return at, row, errOrdinaryStatusEvidence
	}
	row.State = "suspended"
	return measured.UTC().Truncate(time.Millisecond), row, nil
}
