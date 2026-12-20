// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// InstallationWorkloadTarget pins the first ordinary workload assignment of a
// tenant Environment. The private API resolves TargetID to the installed owner
// and checks the active placement before returning a usable target.
type InstallationWorkloadTarget struct {
	TargetID          string
	ComponentID       string
	RequiredPlatforms []string
}

// EnrollmentOrders checks an authorized target and derives its canonical DB
// requests after confirming the installed workload and its live federation.
func (w InstallationWorkloadTarget) EnrollmentOrders(target *ioriv1.ControllerTarget, scope dborderowner.Scope, subject,
	cluster, audience string,
) ([]SourceOrder, error) {
	pin, err := w.pin()
	if err != nil {
		return nil, err
	}
	if err := validateInstallationWorkloadIdentity(target, cluster, audience); err != nil {
		return nil, err
	}
	return projectTarget(target, scope, subject, pin)
}

const initialAssignmentGeneration = 1

type installationWorkloadPin struct {
	target      store.FenceTarget
	componentID string
	policy      *ioriv1.TrustedBuildState
}

func (w InstallationWorkloadTarget) pin() (*installationWorkloadPin, error) {
	if !jwsv1.ValidID(w.TargetID) || !spec.ValidComponentID(w.ComponentID) ||
		len(w.RequiredPlatforms) == 0 || slices.Contains(w.RequiredPlatforms, "") {
		return nil, dborderowner.ErrInvalid
	}
	return &installationWorkloadPin{
		target:      store.FenceTarget{Kind: "workloads", TargetID: w.TargetID},
		componentID: w.ComponentID,
		policy: &ioriv1.TrustedBuildState{
			Mode: "base", AssignmentGeneration: initialAssignmentGeneration,
			RequiredPlatforms: slices.Clone(w.RequiredPlatforms), TransitionOpen: proto.Bool(false),
		},
	}, nil
}

func (p *installationWorkloadPin) matchesAssignment(target *ioriv1.ControllerTarget, inventory []store.FenceTarget) bool {
	summary := target.GetTarget()
	return summary.GetGeneration() == initialAssignmentGeneration && summary.GetRevision() > 0 &&
		len(inventory) == 1 && inventory[0] == p.target &&
		len(target.GetRouteRetirements()) == 0 && len(target.GetWorkloadRetirements()) == 0 && !target.GetMoreWorkloadRetirements() &&
		target.GetActiveTrustedBuildBarrier() == nil && proto.Equal(target.GetTrustedBuildState(), p.policy) &&
		len(target.ProtoReflect().GetUnknown()) == 0 && len(summary.ProtoReflect().GetUnknown()) == 0 &&
		len(summary.GetAddress().ProtoReflect().GetUnknown()) == 0 && len(target.GetProtectedTargets()[0].ProtoReflect().GetUnknown()) == 0
}

func (p *installationWorkloadPin) matchesWorkload(current *ioriv1.SpecSnapshot, normalized spec.Normalized) bool {
	components, fingerprints := normalized.Spec.GetComponents(), current.GetComponentFingerprints()
	if len(components) != 1 || len(fingerprints) != 1 {
		return false
	}
	component := components[0]
	return component.GetComponentId() == p.componentID && component.GetRoute() == nil &&
		(component.GetKind() == "web" || component.GetKind() == "worker") && len(component.ProtoReflect().GetUnknown()) == 0 &&
		proto.Equal(fingerprints[0], &ioriv1.ComponentFingerprint{
			ComponentId: p.componentID, Fingerprint: normalized.ComponentFingerprints[p.componentID],
		})
}
