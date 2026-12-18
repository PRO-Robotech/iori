// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func (w *loadedAssignmentInstallationWorkload) reconcileReadyManagedHTTPS(
	ensureIssuer func(context.Context, *kubeobserve.ManagedHTTPSRoute, func(context.Context) error) (string, error),
) assignmentcontroller.ManagedHTTPSReconciler {
	return func(ctx context.Context, workload assignmentcontroller.ManagedHTTPSWorkload,
		checkCurrent assignmentcontroller.ManagedHTTPSCurrentCheck,
	) (kubeobserve.ManagedHTTPSObservation, error) {
		var empty kubeobserve.ManagedHTTPSObservation
		runtime := w.managedHTTPS()
		if runtime == nil || ensureIssuer == nil || ctx == nil || checkCurrent == nil {
			return empty, kubeobserve.ErrManagedHTTPSPending
		}
		attempt, cancel := context.WithCancel(ctx)
		defer cancel()
		if err := checkCurrent(attempt, nil); err != nil {
			return empty, err
		}
		scope, component, version := workload.Scope, workload.ComponentID, workload.Revision
		plan, err := w.planManagedHTTPS(attempt, scope, component, version)
		if err != nil {
			return empty, err
		}
		if workload.Traffic.Revision != version {
			return empty, workloadfence.ErrStale
		}
		if err := workload.Traffic.ValidateFor(plan); err != nil {
			return empty, err
		}
		issuerPlan := plan.IssuerPlan()
		checkIssuer := func(check context.Context) error {
			if err := attempt.Err(); err != nil {
				return err
			}
			return runtime.authority.checkCurrent(check, scope, component, version, checkCurrent,
				func(ctx context.Context, current managedHTTPSSelection) error {
					if current.plan.IssuerPlan() != issuerPlan {
						return workloadfence.ErrStale
					}
					return runtime.observer.VerifyCreateWorkload(ctx, current.plan)
				})
		}
		if err := checkCurrent(attempt, nil); err != nil {
			return empty, err
		}
		issuerUID, err := ensureIssuer(attempt, plan, checkIssuer)
		if err != nil {
			return empty, err
		}
		return w.reconcileManagedHTTPS(attempt, scope, component, version, issuerUID, issuerPlan, checkCurrent, workload.Traffic)
	}
}
