// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

var errInstallationJobEnrollment = errors.New("installation Job discovery requires an exact federated assignment and protected Job owner")

// InstallationJobOwner is the installed control transport for foreign Job-only
// placements. It independently authorizes runs for the exact scope in every call.
type InstallationJobOwner struct {
	TargetID, ClusterID, Binding string
	Transport                    OwnerTransport
	StatusReporter               StatusReporter
	Prepare                      func(context.Context, ownercontrol.Scope, *ioriv1.ControllerTarget) error
}

func (j InstallationJobOwner) valid() bool {
	return jwsv1.ValidID(j.TargetID) && jwsv1.ValidID(j.ClusterID) && digestPattern.MatchString(j.Binding) &&
		j.Transport != nil && j.StatusReporter != nil
}

func (c *Controller) readInstallationJobCandidate(enrollment Enrollment, listed *ioriv1.ControllerTargetSummary,
	target *ioriv1.ControllerTarget, job InstallationJobOwner,
) (Enrollment, snapshot, bool, error) {
	if !proto.Equal(listed, target.GetTarget()) {
		return Enrollment{}, snapshot{}, false, errTargetChanged
	}
	owner := &enrollment.Owners[0]
	owner.Target = store.FenceTarget{Kind: "jobs", TargetID: job.TargetID}
	owner.OrdinaryWorkloadComponentID = ""
	owner.PrepareOrdinaryWorkloadPlan = nil
	owner.Transport = job.Transport
	owner.JobComponentID = initialJobComponent(target)
	if job.Prepare != nil {
		scope := owner.Scope
		owner.PrepareJobPlan = func(ctx context.Context, current *ioriv1.ControllerTarget) error {
			return job.Prepare(ctx, scope, current)
		}
	}
	enrollment.installationJobCluster = job.ClusterID
	enrollment.ActiveRevision = nil
	enrollment.RecoverWorkloads = nil
	enrollment.StatusReporter = job.StatusReporter
	material := "iori/installation-job-enrollment/v1\x00" + enrollment.Binding + "\x00" + job.Binding + "\x00" + owner.JobComponentID
	enrollment.Binding = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(material)))
	live, err := c.checkTarget(enrollment, target)
	if err != nil {
		return Enrollment{}, snapshot{}, false, err
	}
	if _, normalized, err := enrolledRevisionSpec(live.target, enrollment, live.mode); err != nil || normalized == nil {
		return Enrollment{}, snapshot{}, false, errTargetChanged
	}
	enrollment.installationPair = live.pair
	return enrollment, live, true, nil
}

func (c *Controller) acceptsInstallationJobTarget(enrollment Enrollment, target *ioriv1.ControllerTarget) bool {
	if c.account == nil || c.account.installation == nil || len(enrollment.Owners) != 1 || installationHasRetirements(target) {
		return false
	}
	controller, home := c.account.installation.BoundController()
	owner := enrollment.Owners[0]
	return controller == owner.ControllerID && home == c.account.template.Address.AccountID && enrollment.Address.AccountID != home &&
		target.GetTarget().GetGeneration() == 1 && target.GetTarget().GetRevision() > 0 &&
		componentPattern.MatchString(owner.JobComponentID) && owner.JobComponentID == initialJobComponent(target)
}

func initialJobComponent(target *ioriv1.ControllerTarget) string {
	declaration := target.GetCurrent().GetSpec()
	components := declaration.GetComponents()
	if len(components) != 1 || components[0].GetKind() != "job" || len(declaration.GetDatabaseRequests()) != 0 {
		return ""
	}
	return components[0].GetComponentId()
}

func hasInstalledJobTarget(target *ioriv1.ControllerTarget, id string) bool {
	inventory := target.GetProtectedTargets()
	return len(inventory) == 1 && inventory[0].GetKind() == "jobs" && inventory[0].GetTargetId() == id
}
