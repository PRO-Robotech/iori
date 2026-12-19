// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"fmt"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func (w *loadedAssignmentInstallationWorkload) publishManagedHTTPSObservation(ctx context.Context, workload assignmentcontroller.ManagedHTTPSWorkload,
	observation kubeobserve.ManagedHTTPSObservation, checkCurrent assignmentcontroller.ManagedHTTPSCurrentCheck,
) error {
	runtime := w.managedHTTPS()
	if ctx == nil || runtime == nil || runtime.registry == nil || checkCurrent == nil || observation.AccessLogBinding == nil {
		return kubeobserve.ErrManagedHTTPSPending
	}
	binding := *observation.AccessLogBinding
	// Verify exactly the binding submitted to the registry on every attempt.
	observation.AccessLogBinding = &binding
	basis := workload.Traffic
	profile := runtime.authority.profile
	if binding.InstallationID != workload.Scope.InstallationID || binding.InstallationID != profile.InstallationID ||
		binding.ClusterID != basis.ClusterID || binding.ClusterID != profile.ClusterID ||
		binding.ComponentID != workload.ComponentID || binding.Address != kubeobserve.RouteReferenceAddress(workload.Scope.Address) ||
		binding.Revision != workload.Revision || binding.Revision != basis.Revision ||
		binding.NamespaceUID != basis.NamespaceUID || binding.DeploymentUID != basis.DeploymentUID {
		return workloadfence.ErrStale
	}
	confirm := func(ctx context.Context) error {
		return runtime.authority.checkCurrent(ctx, workload.Scope, workload.ComponentID, workload.Revision, checkCurrent,
			func(ctx context.Context, selected managedHTTPSSelection) error {
				if err := basis.ValidateFor(selected.plan); err != nil {
					return err
				}
				return runtime.observer.VerifyAccessLogBinding(ctx, selected.plan, observation)
			})
	}
	if err := observationregistry.Publish(ctx, runtime.registry, binding, confirm); err != nil {
		return fmt.Errorf("publish managed HTTPS observation: %w", err)
	}
	return nil
}
