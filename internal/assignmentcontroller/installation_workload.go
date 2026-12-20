// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// InstallationWorkloadFactory connects a freshly accepted foreign target to
// the installed Kubernetes identity provisioner and one exact ordinary owner.
// ProvisionIdentity must use authorize before any native write. An active
// target obtains its native identity only from the completed slot receipt.
// Build constructs the installed capabilities for those UIDs without acting
// on the workload. The resulting owner must bind from the completed receipt.
// Factories may serve different Applications concurrently. Identity
// provisioning for an Account and effects for an Application are serialized.
type InstallationWorkloadFactory struct {
	ProvisionIdentity func(ctx context.Context, query kubeobserve.WorkloadIdentityQuery, authorize func(context.Context) error) (kubeobserve.ProfileIdentityQuery, error)
	Build             func(ctx context.Context, scope ownercontrol.Scope, componentID string, identity kubeobserve.ProfileIdentityQuery) (InstallationWorkloadEnrollment, error)
	Job               *InstallationJobOwner

	// ReconcileDatabaseScope optionally registers an existing Environment.
	// The controller calls it serially and independently of workload effects.
	// It must be idempotent and honor context cancellation.
	ReconcileDatabaseScope func(context.Context, fenceproof.Address) error

	// OpenDatabaseScope reconfirms enrollment and prepares a scoped owner.
	// Its operation context ends before Run starts on the installation lease.
	OpenDatabaseScope func(context.Context, fenceproof.Address, int64, int64) (InstallationDatabaseSession, error)

	// SweepDatabaseMetrics retires obsolete scrapes in bounded background
	// batches for this installation, including after an owner restarts.
	SweepDatabaseMetrics func(context.Context)
}

// InstallationDatabaseSession occupies the installation's single database
// admission slot until Run returns, including after its context is canceled.
type InstallationDatabaseSession struct {
	ValidUntil time.Time
	Run        func(context.Context) error
	// Release runs once even if a newly prepared owner becomes stale before
	// Run starts. An active owner drains before any of its keys are released.
	Release func()
}

// InstallationWorkloadEnrollment supplies one slot and its exact owner.
// The controller publishes the completed creation receipt for that slot.
// OwnerBinding pins the installed owner configuration independently of its
// Deployment UID. An optional Release closes this enrollment's resources.
type InstallationWorkloadEnrollment struct {
	Slot           InitialWorkloadSlot
	Owner          Owner
	OwnerBinding   string
	StatusReporter StatusReporter
	Status         *InstallationWorkloadStatus
	ManagedHTTPS   *InstallationManagedHTTPS
	// ReconcileWorkloadLogs observes application Pod ownership throughout startup and execution.
	ReconcileWorkloadLogs func(context.Context, workloadfence.Pair, func(context.Context) error) error
	Release               func()
}

// InstallationWorkloadStatus provides the observer and snapshot reader for the
// exact enrollment. The controller pins the native lifetimes from its durable
// creation receipt, after the slot and owner gates have been confirmed.
type InstallationWorkloadStatus struct {
	Observer OrdinaryStatusObserver
	Readback rolloutsampler.RuntimeReader
}

// The installation template can describe a logical owner without an endpoint.
// The exact owner is supplied by the factory only after native identity proof.
type unboundInstallationWorkload struct{}

func (unboundInstallationWorkload) PostStatus(context.Context, []byte) ([]byte, int, error) {
	return nil, 0, errInstallationEnrollment
}

func installationHasRetirements(target *ioriv1.ControllerTarget) bool {
	return len(target.GetRouteRetirements()) != 0 || len(target.GetWorkloadRetirements()) != 0 || target.GetMoreWorkloadRetirements()
}

func (c *Controller) acceptsInstallationWorkloadTarget(enrollment Enrollment, target *ioriv1.ControllerTarget) bool {
	if c.account == nil || c.account.installation == nil || len(enrollment.Owners) != 1 {
		return false
	}
	controllerID, home := c.account.installation.BoundController()
	return controllerID == enrollment.Owners[0].ControllerID && home == c.account.template.Address.AccountID &&
		enrollment.Address.AccountID != home && !installationHasRetirements(target)
}

func (c *Controller) bindInstallationWorkload(ctx context.Context, enrollment Enrollment, live snapshot,
	recheck func(context.Context, Enrollment, snapshot) error,
) (Enrollment, error) {
	enrollment.installationPair = live.pair
	enrollment.installationInitialWorkload = true
	owner := enrollment.Owners[0]
	factory := c.account.workloadFactory
	identity, err := c.installationWorkloadIdentity(ctx, enrollment, live)
	if err != nil {
		return Enrollment{}, err
	}
	prepared, err := factory.Build(ctx, owner.Scope, owner.OrdinaryWorkloadComponentID, identity)
	keep := false
	defer func() {
		if !keep && prepared.Release != nil {
			prepared.Release()
		}
	}()
	if err != nil {
		return Enrollment{}, err
	}
	if prepared.Owner.Scope != owner.Scope || prepared.Owner.OrdinaryWorkloadComponentID != owner.OrdinaryWorkloadComponentID ||
		prepared.Owner.JobComponentID != "" || prepared.Owner.Transport == nil || !digestPattern.MatchString(prepared.OwnerBinding) {
		return Enrollment{}, errInstallationEnrollment
	}
	if prepared.Slot.TargetID != owner.Target.TargetID || !prepared.Slot.Creator.MatchesProfileIdentity(identity) {
		return Enrollment{}, errInitialSlotEnrollment
	}
	if prepared.StatusReporter != nil {
		enrollment.StatusReporter = prepared.StatusReporter
	}
	if prepared.Status != nil {
		if enrollment.StatusReporter == nil || prepared.Status.Observer == nil || prepared.Status.Readback == nil {
			return Enrollment{}, errOrdinaryStatusEvidence
		}
		status := *prepared.Status
		enrollment.installationStatus = &status
	}
	if prepared.ManagedHTTPS != nil {
		if enrollment.installationStatus == nil || prepared.ManagedHTTPS.Reconcile == nil {
			return Enrollment{}, errInstallationEnrollment
		}
		managed := *prepared.ManagedHTTPS
		enrollment.installationManagedHTTPS = &managed
	}
	enrollment.reconcileWorkloadLogs = prepared.ReconcileWorkloadLogs
	prepared.Slot.PublishBinding = true
	material := "iori/installation-initial-workload/v1\x00" + enrollment.Binding + "\x00" + prepared.OwnerBinding
	enrollment.Binding = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(material)))
	enrollment.InitialWorkloadSlot = &prepared.Slot
	enrollment.Owners[0] = prepared.Owner
	enrollment.Binding, err = enrollment.initialSlotBinding()
	if err != nil {
		return Enrollment{}, err
	}
	if err := recheck(ctx, enrollment, live); err != nil {
		return Enrollment{}, err
	}
	keep = true
	enrollment.releaseInstallationOwner = prepared.Release
	return enrollment, nil
}

func (c *Controller) installationStatusProfile(enrollment Enrollment, p pair) (OrdinaryStatusProfile, error) {
	if !enrollment.installationInitialWorkload || enrollment.installationPair != p || len(enrollment.Owners) != 1 ||
		enrollment.InitialWorkloadSlot == nil || enrollment.installationStatus == nil {
		return OrdinaryStatusProfile{}, errOrdinaryStatusEvidence
	}
	owner := enrollment.Owners[0]
	receipt, err := c.journal.Access().ReadInitialSlotReceipt(owner.Scope, owner.OrdinaryWorkloadComponentID,
		workloadfence.Pair{Generation: p.Generation, Revision: p.Revision, TargetsDigest: p.Digest})
	if err != nil {
		return OrdinaryStatusProfile{}, err
	}
	creator := enrollment.InitialWorkloadSlot.Creator
	object := receipt.Object
	pin, _, err := creator.EnrollmentBinding(owner.Address.AccountID, owner.Address.ApplicationID)
	pin.UID = object.UID
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: object.ClusterID, AccountID: object.Namespace,
		ApplicationID: owner.Address.ApplicationID, NamespaceUID: kubeobserve.UID(object.NamespaceUID),
		ServiceAccountUID: kubeobserve.UID(receipt.ServiceAccountUID)}
	if err != nil || object != pin || !creator.MatchesProfileIdentity(identity) {
		return OrdinaryStatusProfile{}, errOrdinaryStatusEvidence
	}
	return OrdinaryStatusProfile{
		ComponentID: owner.OrdinaryWorkloadComponentID, EvidenceTargetID: owner.Target.TargetID,
		ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID, DeploymentUID: object.UID,
		Observer: enrollment.installationStatus.Observer, Readback: enrollment.installationStatus.Readback,
	}, nil
}

func (c *Controller) installationWorkloadIdentity(ctx context.Context, enrollment Enrollment, live snapshot) (kubeobserve.ProfileIdentityQuery, error) {
	address := enrollment.Address
	owner := enrollment.Owners[0]
	if live.mode == activeMode {
		p := live.pair
		receipt, err := c.journal.Access().ReadInitialSlotReceipt(owner.Scope, owner.OrdinaryWorkloadComponentID,
			workloadfence.Pair{Generation: p.Generation, Revision: p.Revision, TargetsDigest: p.Digest})
		if err != nil {
			return kubeobserve.ProfileIdentityQuery{}, err
		}
		return kubeobserve.ProfileIdentityQuery{
			ClusterID: receipt.Object.ClusterID, AccountID: address.AccountID, ApplicationID: address.ApplicationID,
			NamespaceUID: kubeobserve.UID(receipt.Object.NamespaceUID), ServiceAccountUID: kubeobserve.UID(receipt.ServiceAccountUID),
		}, nil
	}

	// Different applications share the Account Namespace. Serialize its
	// possible creation together with the application's ServiceAccount.
	release, err := c.journal.identityProvision.acquire(ctx, address.AccountID)
	if err != nil {
		return kubeobserve.ProfileIdentityQuery{}, err
	}
	defer release()

	setup, cancel := context.WithCancel(ctx)
	defer cancel()
	authorize := func(check context.Context) error {
		if err := setup.Err(); err != nil {
			return err
		}
		if check == nil {
			return errInstallationEnrollment
		}
		if err := check.Err(); err != nil {
			return err
		}
		if err := c.recheck(check, enrollment, live); err != nil {
			return err
		}
		if err := setup.Err(); err != nil {
			return err
		}
		return check.Err()
	}
	policyDigest, err := live.policyDigest()
	if err != nil {
		return kubeobserve.ProfileIdentityQuery{}, err
	}
	basis := initialSlotBasis{
		Scope: owner.Scope, ComponentID: owner.OrdinaryWorkloadComponentID,
		Pair: live.pair, SpecDigest: live.target.GetCurrent().GetSpecDigest(), PolicyDigest: policyDigest,
	}
	identity, err := c.account.workloadFactory.ProvisionIdentity(setup, kubeobserve.WorkloadIdentityQuery{
		AccountID: address.AccountID, ApplicationID: address.ApplicationID, CreateScope: basis.preparedCreateScope(),
	}, authorize)
	if err != nil {
		return kubeobserve.ProfileIdentityQuery{}, err
	}
	if identity.AccountID != address.AccountID || identity.ApplicationID != address.ApplicationID {
		return kubeobserve.ProfileIdentityQuery{}, errInstallationEnrollment
	}
	return identity, nil
}
