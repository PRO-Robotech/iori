// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"slices"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ReadVaultWorkloadTarget is called by the private projection authority after
// authenticating an exact enrolled runtime peer. It never acts as a controller.
// Only the declaration and the assignment coordinates needed to project ACLs
// are returned over that interface. A nil result confirms withdrawal.
func (s *Service) ReadVaultWorkloadTarget(ctx context.Context, address store.Address,
	componentID, targetID string,
) (*ioriv1.ControllerTarget, error) {
	return s.readVaultWorkloadTarget(ctx, address, componentID, targetID, nil, workloadACLTarget)
}

// ReadInstallationVaultWorkloadTarget rechecks the exact current assignment
// under the controller and home Account pinned by the private runtime profile.
func (s *Service) ReadInstallationVaultWorkloadTarget(ctx context.Context, pin VaultWorkloadInstallation,
	address store.Address, componentID string,
) (*ioriv1.ControllerTarget, error) {
	if !pin.valid() || !validInstallationWorkloadProject(address) {
		return nil, apierror.NotFound()
	}
	return s.readVaultWorkloadTarget(ctx, address, componentID, pin.TargetID, &pin, workloadACLTarget)
}

// ReadInstallationDatabaseTarget is reserved for the metadata broker. A
// database registration needs the live federated identity and base policy.
// Ordinary ACL callers retain their narrower projection.
func (s *Service) ReadInstallationDatabaseTarget(ctx context.Context, pin VaultWorkloadInstallation,
	address store.Address, componentID string,
) (*ioriv1.ControllerTarget, error) {
	if !pin.valid() || !validInstallationWorkloadProject(address) || address.AccountID == pin.ControllerHomeAccountID {
		return nil, apierror.NotFound()
	}
	return s.readVaultWorkloadTarget(ctx, address, componentID, pin.TargetID, &pin, workloadDatabaseTarget)
}

// ReadInstallationManagedHTTPSTarget selects an installed workload for the
// private issuer API. An explicitly configured route can withdraw a previous
// managed route. It cannot authorize an automatic issuer.
func (s *Service) ReadInstallationManagedHTTPSTarget(ctx context.Context, pin VaultWorkloadInstallation,
	address store.Address, componentID string,
) (*ioriv1.ControllerTarget, error) {
	if !pin.valid() || !validInstallationWorkloadProject(address) || address.AccountID == pin.ControllerHomeAccountID {
		return nil, apierror.NotFound()
	}
	return s.readVaultWorkloadTarget(ctx, address, componentID, pin.TargetID, &pin, workloadManagedHTTPSTarget)
}

type vaultWorkloadTargetUse uint8

const (
	workloadACLTarget vaultWorkloadTargetUse = iota
	workloadDatabaseTarget
	workloadJobTarget
	workloadManagedHTTPSTarget
)

func (s *Service) readVaultWorkloadTarget(ctx context.Context, address store.Address, componentID, targetID string,
	pin *VaultWorkloadInstallation, use vaultWorkloadTargetUse,
) (*ioriv1.ControllerTarget, error) {
	if !s.AssignmentsEnabled() || !validApplicationAddress(applicationAddress(address), address.ApplicationID) ||
		!environmentIDPattern.MatchString(address.EnvironmentID) || (use != workloadJobTarget && !jwsv1.ValidID(componentID)) || !jwsv1.ValidID(targetID) {
		return nil, apierror.NotFound()
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	registered, err := s.registration.Confirmed(ctx, address)
	if err != nil {
		return nil, authorityError(err)
	}
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	if !registered {
		return nil, nil
	}
	first, err := s.assignments.repo.ReadAssignment(ctx, address)
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	if errors.Is(err, store.ErrNotFound) || (err == nil && first.Address == address && first.Latest == nil) {
		return nil, nil
	}
	if err != nil {
		return nil, storageError(err)
	}
	if first.Address != address {
		return nil, apierror.Dependency()
	}
	target := store.FenceTarget{Kind: "workloads", TargetID: targetID}
	if use == workloadJobTarget {
		target.Kind = "jobs"
	}
	var controller string
	if pin == nil {
		controller = first.Latest.ControllerSubjectID
	} else {
		selected, err := pin.selectsTarget(first, target.Kind)
		if err != nil || !selected {
			return nil, err
		}
		controller = pin.ControllerSubjectID
	}
	record, mode := currentControllerAssignment(first, controller)
	if record == nil || (pin != nil && mode == "active" && !sameStatusAssignment(record, first.Active)) {
		return nil, apierror.Dependency()
	}
	planState := "outdated"
	if mode == "active" && slices.Contains(record.Targets, target) {
		planState, err = s.assignmentPlanState(ctx, first)
		if err != nil {
			return nil, err
		}
	}
	current, err := s.assignments.repo.ReadAssignment(ctx, address)
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	if errors.Is(err, store.ErrNotFound) || (err == nil && current.Address == address && current.Latest == nil) {
		return nil, nil
	}
	if err != nil {
		return nil, storageError(err)
	}
	if pin != nil && current.Address == address {
		selected, err := pin.selectsTarget(current, target.Kind)
		if err != nil || !selected {
			return nil, err
		}
	}
	latest, latestMode := currentControllerAssignment(current, controller)
	if latest == nil || latestMode != mode || !sameAssignmentPlanBasis(first, current) ||
		!first.TrustedBuild.Equal(current.TrustedBuild) ||
		(first.Current != nil && (current.Current == nil || first.Current.Digest != current.Current.Digest)) {
		return nil, apierror.Dependency()
	}
	registered, err = s.registration.Confirmed(ctx, address)
	if err != nil {
		return nil, authorityError(err)
	}
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	if !registered {
		return nil, nil
	}

	switch use {
	case workloadJobTarget:
		return s.installedJobWorkloadTarget(ctx, current, latest, mode, planState)
	case workloadDatabaseTarget, workloadManagedHTTPSTarget:
		return s.installedApplicationTarget(ctx, current, latest, mode, planState, componentID, use)
	}
	reply := &ioriv1.ControllerTarget{
		Target: controllerTargetSummary(current, latest, mode), PlanState: planState,
		ProtectedTargetsDigest: latest.TargetsDigest,
		ProtectedTargets:       make([]*ioriv1.FenceTarget, 0, len(latest.Targets)),
	}
	for _, item := range latest.Targets {
		reply.ProtectedTargets = append(reply.ProtectedTargets, &ioriv1.FenceTarget{Kind: item.Kind, TargetId: item.TargetID})
	}
	if mode != "active" || planState != "usable" || current.Current == nil {
		return reply, nil
	}
	accepted, err := snapshotMessage(current.Current)
	if err != nil {
		return nil, apierror.Internal()
	}
	// Removal of the requested component is a verified empty projection.
	// Return the coordinates without the contents of unrelated components.
	if !slices.ContainsFunc(accepted.GetSpec().GetComponents(), func(component *ioriv1.ComponentSpec) bool {
		return component.GetComponentId() == componentID && (component.GetKind() == "web" || component.GetKind() == "worker")
	}) {
		reply.PlanState = "outdated"
		return reply, nil
	}
	reply.Current = accepted
	return reply, nil
}

func (s *Service) installedApplicationTarget(ctx context.Context, current store.AssignmentState, latest *store.AssignmentRecord,
	mode, planState, componentID string, use vaultWorkloadTargetUse,
) (*ioriv1.ControllerTarget, error) {
	if mode != "active" || planState != "usable" || current.Current == nil || latest.Generation != 1 ||
		len(latest.Targets) != 1 || len(current.RouteRetirements) != 0 || len(current.WorkloadRetirements) != 0 ||
		current.MoreWorkloadRetirements || current.TrustedBuild.Mode != "base" || current.TrustedBuild.Transition != nil ||
		current.TrustedBuild.TransitionOpen {
		return nil, nil
	}
	reply, err := controllerTargetMessage(current, latest, mode, planState)
	if err != nil {
		return nil, err
	}
	components := reply.GetCurrent().GetSpec().GetComponents()
	if len(components) != 1 || components[0].GetComponentId() != componentID ||
		(components[0].GetKind() != "worker" && components[0].GetKind() != "web") || (use == workloadDatabaseTarget && components[0].GetRoute() != nil) {
		return nil, nil
	}
	identity, err := s.controllerWorkloadIdentity(ctx, current, mode)
	if err != nil || identity == nil {
		return nil, err
	}
	reply.LiveWorkloadIdentity = identity
	return reply, nil
}
