// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ReadInstallationJobTarget supplies one accepted, active Job target to the
// proxy's private Job authorities. It uses the independent registration and
// live federation reads and exposes no controller operations.
func (s *Service) ReadInstallationJobTarget(ctx context.Context, pin VaultWorkloadInstallation, address store.Address) (*ioriv1.ControllerTarget, error) {
	if !pin.valid() || !validInstallationWorkloadProject(address) || address.AccountID == pin.ControllerHomeAccountID {
		return nil, apierror.NotFound()
	}
	return s.readVaultWorkloadTarget(ctx, address, "", pin.TargetID, &pin, workloadJobTarget)
}

func (s *Service) installedJobWorkloadTarget(ctx context.Context, current store.AssignmentState, latest *store.AssignmentRecord,
	mode, planState string,
) (*ioriv1.ControllerTarget, error) {
	if mode != "active" || planState != "usable" || latest.Generation != 1 || len(latest.Targets) != 1 || latest.InitialJobComponent == "" ||
		latest.InitialJobComponent != store.InitialJobComponent(current.Current) || len(current.RouteRetirements) != 0 ||
		len(current.WorkloadRetirements) != 0 || current.MoreWorkloadRetirements {
		return nil, nil
	}
	reply, err := controllerTargetMessage(current, latest, mode, planState)
	if err != nil {
		return nil, err
	}
	identity, err := s.controllerWorkloadIdentity(ctx, current, mode)
	if err != nil || identity == nil {
		return nil, err
	}
	reply.LiveWorkloadIdentity = identity
	return reply, nil
}
