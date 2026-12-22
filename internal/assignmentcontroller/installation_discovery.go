// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/targetstate"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type installationAccountReader interface {
	AccountReader
	BoundController() (controllerID, homeAccountID string)
}

var errInstallationEnrollment = errors.New("installation Project discovery requires an exact controller and one ordinary workload owner")

// NewForInstallation also considers first workload assignments in other
// Accounts. A foreign target needs a fresh API decision and an exact owner
// observation. With an installed factory, reconciliation creates and confirms
// the first native slot before it asks the owner to observe that lifetime.
func NewForInstallation(reader AccountReader, reporter Reporter, journal *Journal, verifier *fenceproof.Verifier, template Enrollment,
	factories ...InstallationWorkloadFactory,
) (*Controller, error) {
	installation, ok := reader.(installationAccountReader)
	if !ok || len(template.Owners) != 1 || len(factories) > 1 {
		return nil, errInstallationEnrollment
	}
	controllerID, home := installation.BoundController()
	owner := template.Owners[0]
	if !jwsv1.ValidID(controllerID) || controllerID != owner.ControllerID || home != template.Address.AccountID ||
		owner.Target.Kind != "workloads" || !componentPattern.MatchString(owner.OrdinaryWorkloadComponentID) {
		return nil, errInstallationEnrollment
	}
	if len(factories) != 0 {
		if factories[0].ProvisionIdentity == nil || factories[0].Build == nil {
			return nil, errInstallationEnrollment
		}
		if job := factories[0].Job; job != nil && !job.valid() {
			return nil, errInstallationJobEnrollment
		}
		if owner.Transport == nil {
			template.Owners = slices.Clone(template.Owners)
			template.Owners[0].Transport = unboundInstallationWorkload{}
		}
	}
	c, err := NewForAccount(reader, reporter, journal, verifier, template)
	if err != nil {
		return nil, err
	}
	c.account.installation = installation
	if len(factories) != 0 {
		factory := factories[0]
		if factory.Job != nil {
			job := *factory.Job
			factory.Job = &job
		}
		c.account.workloadFactory = &factory
	}
	return c, nil
}

func (c *Controller) readInstallationCandidate(ctx context.Context, address fenceproof.Address,
	candidate *ioriv1.ControllerTargetSummary, allowDiscoveryAdvance bool,
) (Enrollment, snapshot, bool, error) {
	template := c.account.template
	controllerID, home := c.account.installation.BoundController()
	if controllerID != template.Owners[0].ControllerID || home != template.Address.AccountID ||
		address.AccountID == home || !jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) {
		return Enrollment{}, snapshot{}, false, errInstallationEnrollment
	}
	enrollment := bindProjectTemplate(template, address)
	target, err := c.reader.GetTarget(ctx, address.EnvironmentID)
	if err != nil {
		return Enrollment{}, snapshot{}, false, classifyControllerTargetRead(err)
	}
	if job := c.account.workloadFactory; job != nil && job.Job != nil && hasInstalledJobTarget(target, job.Job.TargetID) {
		return c.readInstallationJobCandidate(enrollment, candidate, target, *job.Job)
	}
	live, err := c.checkTarget(enrollment, target)
	if err != nil {
		return Enrollment{}, snapshot{}, false, err
	}
	current := live.target.GetTarget()
	pendingAdvance := allowDiscoveryAdvance && nativePendingSummaryAdvanced(candidate, current)
	if live.pair.Generation != 1 || targetstate.HasRetirements(live.target) ||
		(!proto.Equal(candidate, current) && !pendingAdvance &&
			!(allowDiscoveryAdvance && nativeActiveRevisionAdvanced(candidate, current))) {
		return Enrollment{}, snapshot{}, false, errTargetChanged
	}
	_, normalized, err := enrolledRevisionSpec(live.target, enrollment, live.mode)
	if err != nil {
		return Enrollment{}, snapshot{}, false, err
	}
	if normalized == nil {
		// A first assignment can be visible while its first spec is still absent.
		if live.mode != pendingMode {
			return Enrollment{}, snapshot{}, false, errTargetChanged
		}
		return enrollment, live, false, nil
	}
	owner := enrollment.Owners[0]
	components := normalized.Spec.GetComponents()
	if len(components) != 1 || components[0].GetComponentId() != owner.OrdinaryWorkloadComponentID ||
		components[0].GetRoute() != nil || (components[0].GetKind() != "web" && components[0].GetKind() != "worker") {
		return Enrollment{}, snapshot{}, false, errInstallationEnrollment
	}
	if pendingAdvance {
		// Never hand an enrollment prepared from a different LIST result to a worker.
		progress := &nativePendingProgress{confirmed: live}
		if live.mode == activeMode {
			receipt, err := c.nativeDiscoveryReceipt(owner, live)
			if err != nil {
				return Enrollment{}, snapshot{}, false, err
			}
			if !nativeDiscoveryIdentity(live, receipt.Object.ClusterID) {
				return Enrollment{}, snapshot{}, false, errTargetChanged
			}
			progress.receipt = &receipt
		} else if live.target.GetLiveWorkloadIdentity() != nil {
			return Enrollment{}, snapshot{}, false, errTargetChanged
		}
		return Enrollment{}, snapshot{}, false, progress
	}
	return enrollment, live, true, nil
}

func (c *Controller) discoverInstallationTarget(ctx context.Context, address fenceproof.Address,
	candidate *ioriv1.ControllerTargetSummary,
) (Enrollment, bool, error) {
	enrollment, live, ready, err := c.readInstallationCandidate(ctx, address, candidate, false)
	if err != nil || !ready {
		return Enrollment{}, false, err
	}
	if enrollment.installationJobCluster != "" {
		bound, err := c.bindInstallationJob(ctx, enrollment, live)
		return bound, err == nil, err
	}
	owner := enrollment.Owners[0]
	if c.account.workloadFactory != nil {
		bound, err := c.bindInstallationWorkload(ctx, enrollment, live, c.recheck)
		return bound, err == nil, err
	}
	request := action("read-slot", live.pair)
	request.ComponentID = owner.OrdinaryWorkloadComponentID
	slot, err := ownerCall[ownercontrol.WorkloadSlotIdentity](ctx, owner, request, "slot")
	if err != nil {
		return Enrollment{}, false, err
	}
	if slot.Namespace != address.AccountID || slot.ClusterID == "" || slot.NamespaceUID == "" || slot.Name == "" || slot.UID == "" {
		return Enrollment{}, false, errOwnerResponse
	}
	enrollment.installationPair = live.pair
	if err := c.recheck(ctx, enrollment, live); err != nil {
		return Enrollment{}, false, err
	}
	binding, err := json.Marshal(struct {
		Enrollment string
		Slot       ownercontrol.WorkloadSlotIdentity
	}{enrollment.Binding, slot})
	if err != nil {
		return Enrollment{}, false, err
	}
	material := append([]byte("iori/installation-workload-enrollment/v1\x00"), binding...)
	enrollment.Binding = fmt.Sprintf("sha256:%x", sha256.Sum256(material))
	return enrollment, true, nil
}
