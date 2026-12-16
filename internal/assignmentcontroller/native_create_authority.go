// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// CheckPreparedWorkloadCreate verifies the current, accepted first assignment
// independently of the reconciling request. A synchronous webhook must never
// acquire locks held by the reconciliation that submitted the Kubernetes write.
func (c *Controller) CheckPreparedWorkloadCreate(ctx context.Context, receipt kubeobserve.PreparedWorkloadCreate) error {
	if c == nil || c.account == nil || c.account.installation == nil || c.account.workloadFactory == nil {
		return errInstallationEnrollment
	}
	scope := receipt.Scope
	template := c.account.template
	address := scope.Address
	if address.AccountID == template.Address.AccountID || !jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		scope.Generation != 1 || scope.Revision <= 0 {
		return errInstallationEnrollment
	}
	enrollment := bindProjectTemplate(template, address)
	owner := enrollment.Owners[0]
	if scope.InstallationID != owner.InstallationID || scope.ControllerID != owner.ControllerID ||
		scope.TargetID != owner.Target.TargetID || scope.ComponentID != owner.OrdinaryWorkloadComponentID {
		return errInstallationEnrollment
	}
	enrollment.installationInitialWorkload = true
	live, err := c.readTarget(ctx, enrollment)
	if err != nil {
		return err
	}
	if live.mode != pendingMode || live.pair != (pair{Generation: scope.Generation, Revision: scope.Revision, Digest: scope.TargetsDigest}) ||
		live.target.GetCurrent().GetSpecDigest() != scope.SpecDigest {
		return errTargetChanged
	}
	policy, err := live.policyDigest()
	if err != nil || policy != scope.PolicyDigest {
		return errTargetChanged
	}
	_, normalized, err := enrolledRevisionSpec(live.target, enrollment, pendingMode)
	if err != nil {
		return err
	}
	if normalized == nil {
		return errTargetChanged
	}
	components := normalized.Spec.GetComponents()
	if len(components) != 1 || components[0].GetComponentId() != scope.ComponentID ||
		components[0].GetRoute() != nil || (components[0].GetKind() != "web" && components[0].GetKind() != "worker") {
		return errInstallationEnrollment
	}
	return ctx.Err()
}
