// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ManagedHTTPSWorkload identifies a ready revision in an accepted workload
// report. ReadyAt is the protected ordinary observation point.
type ManagedHTTPSWorkload struct {
	Scope       ownercontrol.Scope
	ComponentID string
	Revision    kubeobserve.ManagedHTTPSRevision
	ReadyAt     time.Time
}

// ManagedHTTPSReconciler uses checkCurrent before each external mutation.
type ManagedHTTPSReconciler func(ctx context.Context, workload ManagedHTTPSWorkload,
	checkCurrent func(context.Context) error,
) (kubeobserve.ManagedHTTPSObservation, error)

// InstallationManagedHTTPS provisions and observes managed HTTPS for one
// installed web workload. Observed may consume a successful observation after
// the controller rechecks authority. Consumers verify traffic attribution
// before publishing the endpoint as serving the active revision.
type InstallationManagedHTTPS struct {
	Reconcile ManagedHTTPSReconciler
	Observed  func(ctx context.Context, workload ManagedHTTPSWorkload, observation kubeobserve.ManagedHTTPSObservation) error
}

func (c *Controller) reconcileInstallationHTTPS(ctx context.Context, enrollment Enrollment,
	active snapshot, at time.Time, workloads []*ioriv1.ComponentObservation,
) error {
	managed := enrollment.installationManagedHTTPS
	components := active.target.GetCurrent().GetSpec().GetComponents()
	if managed == nil || !enrollment.installationInitialWorkload || enrollment.installationPair != active.pair ||
		len(enrollment.Owners) != 1 || len(components) != 1 || len(workloads) != 1 {
		return nil
	}
	owner, component, observed := enrollment.Owners[0], components[0], workloads[0]
	if component.GetKind() != "web" || component.GetRoute() != nil ||
		component.GetComponentId() != owner.OrdinaryWorkloadComponentID || observed.GetComponentId() != component.GetComponentId() ||
		observed.GetKind() != "web" || observed.GetState() != "ready" ||
		len(observed.GetReadyInstances()) != int(component.GetReplicas()) {
		return nil
	}

	workload := ManagedHTTPSWorkload{
		Scope: owner.Scope, ComponentID: owner.OrdinaryWorkloadComponentID, ReadyAt: at,
		Revision: kubeobserve.ManagedHTTPSRevision{
			Generation: active.pair.Generation, Revision: active.pair.Revision, TargetsDigest: active.pair.Digest,
		},
	}
	attempt, cancel := context.WithDeadline(ctx, at.Add(statusevidence.Freshness))
	defer cancel()
	checkCurrent := func(check context.Context) error {
		if err := attempt.Err(); err != nil {
			return err
		}
		if check == nil {
			return errInstallationEnrollment
		}
		if _, err := c.readOpenTarget(check, enrollment, active, false); err != nil {
			return err
		}
		return attempt.Err()
	}
	if err := checkCurrent(attempt); err != nil {
		return err
	}
	observation, err := managed.Reconcile(attempt, workload, checkCurrent)
	if err != nil {
		return err
	}
	if err := checkCurrent(attempt); err != nil {
		return err
	}
	if observation.Endpoint == "" || observation.StartedAt.Before(at) ||
		observation.CompletedAt.Before(observation.StartedAt) || !c.now().Before(observation.CertificateNotAfter) {
		return kubeobserve.ErrManagedHTTPSPending
	}
	if managed.Observed != nil {
		return managed.Observed(attempt, workload, observation)
	}
	return nil
}
