// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// The issuer controller reconciles independently. Only the central Iori
// target can confirm a completed assignment for this workload lifetime.
func (w *loadedAssignmentInstallationWorkload) reconcileReadyManagedHTTPS() assignmentcontroller.ManagedHTTPSReconciler {
	return func(ctx context.Context, workload assignmentcontroller.ManagedHTTPSWorkload,
		checkCurrent assignmentcontroller.ManagedHTTPSCurrentCheck,
	) (kubeobserve.ManagedHTTPSObservation, error) {
		var empty kubeobserve.ManagedHTTPSObservation
		runtime := w.managedHTTPS()
		if runtime == nil || ctx == nil || checkCurrent == nil {
			return empty, kubeobserve.ErrManagedHTTPSPending
		}
		attempt, cancel := context.WithCancel(ctx)
		defer cancel()
		if err := checkCurrent(attempt, nil); err != nil {
			return empty, err
		}
		scope, component, version := workload.Scope, workload.ComponentID, workload.Revision
		// Plan validation and the pre-dispatch owner check share fresh
		// opening and closing targets. Each still reads its own fence.
		var plan *kubeobserve.ManagedHTTPSRoute
		var issuerUID string
		if err := runtime.authority.checkCurrent(attempt, scope, component, version, checkCurrent,
			func(ctx context.Context, selected managedHTTPSSelection) error {
				if err := runtime.observer.VerifyCreateWorkload(ctx, selected.plan); err != nil {
					return err
				}
				if workload.Traffic.Revision != version {
					return workloadfence.ErrStale
				}
				if err := workload.Traffic.ValidateFor(selected.plan); err != nil {
					return err
				}
				plan, issuerUID = selected.plan, selected.issuer.GetIssuerUid()
				return nil
			}); err != nil {
			return empty, err
		}
		if issuerUID == "" {
			return empty, kubeobserve.ErrManagedHTTPSPending
		}
		issuerPlan := plan.IssuerPlan()
		return w.reconcileManagedHTTPS(attempt, scope, component, version, issuerUID, issuerPlan, checkCurrent, workload.Traffic)
	}
}
