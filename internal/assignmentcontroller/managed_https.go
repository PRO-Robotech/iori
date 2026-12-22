// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/managedroute"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ManagedHTTPSWorkload identifies a ready revision in an accepted workload
// report. ReadyAt is the protected ordinary observation point.
type ManagedHTTPSWorkload struct {
	Scope       ownercontrol.Scope
	ComponentID string
	Revision    kubeobserve.ManagedHTTPSRevision
	ReadyAt     time.Time
	Traffic     kubeobserve.ManagedHTTPSTrafficBasis
}

// ManagedHTTPSPlanOpening validates the opening target and reads the plan's live
// fence. It only reads evidence and returns a check of the same plan.
type ManagedHTTPSPlanOpening func(context.Context, *ioriv1.ControllerTarget) (ManagedHTTPSPlanClosing, error)

// ManagedHTTPSPlanClosing confirms the plan after the owner's live readback.
type ManagedHTTPSPlanClosing func(context.Context, *ioriv1.ControllerTarget) error

// ManagedHTTPSCurrentCheck confirms the active owner and, when supplied, the
// plan against the same two fresh target reads. It calls the checks synchronously
// within one read-only verification before the caller can proceed.
type ManagedHTTPSCurrentCheck func(context.Context, ManagedHTTPSPlanOpening) error

// ManagedHTTPSReconciler uses checkCurrent before each external mutation.
type ManagedHTTPSReconciler func(ctx context.Context, workload ManagedHTTPSWorkload,
	checkCurrent ManagedHTTPSCurrentCheck,
) (kubeobserve.ManagedHTTPSObservation, error)

// InstallationManagedHTTPS provisions and observes managed HTTPS for one
// installed web workload. Observed may consume a successful observation after
// the controller rechecks authority and the Kubernetes backend proof. It uses
// checkCurrent again immediately before an external mutation.
type InstallationManagedHTTPS struct {
	Reconcile ManagedHTTPSReconciler
	Observed  func(ctx context.Context, workload ManagedHTTPSWorkload, observation kubeobserve.ManagedHTTPSObservation,
		checkCurrent ManagedHTTPSCurrentCheck) error
}

type installationHTTPSWork struct {
	active   snapshot
	workload ManagedHTTPSWorkload
}

type installationHTTPSResult struct {
	deferRefresh bool
	published    bool
	pending      *installationHTTPSWork
}

func (c *Controller) reconcileInstallationHTTPS(ctx context.Context, enrollment Enrollment,
	active snapshot, at time.Time, workloads []*ioriv1.ComponentObservation, ready *effectreadback.WorkloadSnapshot,
) error {
	managed := enrollment.installationManagedHTTPS
	components := active.target.GetCurrent().GetSpec().GetComponents()
	if managed == nil || !enrollment.installationInitialWorkload || enrollment.installationPair != active.pair ||
		len(enrollment.Owners) != 1 || len(components) != 1 || len(workloads) != 1 {
		return nil
	}
	owner, component, observed := enrollment.Owners[0], components[0], workloads[0]
	if !managedroute.Automatic(component) ||
		component.GetComponentId() != owner.OrdinaryWorkloadComponentID || observed.GetComponentId() != component.GetComponentId() ||
		observed.GetKind() != "web" || observed.GetState() != "ready" ||
		len(observed.GetReadyInstances()) != int(component.GetReplicas()) {
		return nil
	}

	if ready == nil || len(enrollment.OrdinaryStatus) != 1 {
		return errOrdinaryStatusEvidence
	}
	pods, err := ready.PodIdentities()
	if err != nil || len(pods) != len(observed.GetReadyInstances()) {
		return errOrdinaryStatusEvidence
	}
	profile := enrollment.OrdinaryStatus[0]
	revision := kubeobserve.ManagedHTTPSRevision{
		Generation: active.pair.Generation, Revision: active.pair.Revision, TargetsDigest: active.pair.Digest,
	}
	traffic := kubeobserve.ManagedHTTPSTrafficBasis{
		Revision: revision, ClusterID: profile.ClusterID, NamespaceUID: profile.NamespaceUID, DeploymentUID: profile.DeploymentUID,
		Pods: make([]kubeobserve.ManagedHTTPSReadyPod, 0, len(pods)),
	}
	for _, pod := range pods {
		traffic.Pods = append(traffic.Pods, kubeobserve.ManagedHTTPSReadyPod{
			UID: kubeobserve.UID(pod.UID), ResourceVersion: kubeobserve.ResourceVersion(pod.ResourceVersion), ContainerID: pod.ContainerID,
		})
	}
	workload := ManagedHTTPSWorkload{
		Scope: owner.Scope, ComponentID: owner.OrdinaryWorkloadComponentID, ReadyAt: at,
		Revision: revision, Traffic: traffic,
	}
	result := enrollment.installationHTTPSResult
	if result != nil && result.deferRefresh {
		// Only immutable observations cross the worker boundary. The HTTPS
		// worker obtains its own enrollment and checks the active target again.
		active.target = proto.CloneOf(active.target)
		active.policy = active.target.GetTrustedBuildState()
		result.pending = &installationHTTPSWork{active: active, workload: workload}
		if timing := enrollment.installationTiming; timing != nil {
			timing.managedHTTPSDeferred = true
		}
		return nil
	}
	err = c.runManagedHTTPS(ctx, enrollment, installationHTTPSWork{active: active, workload: workload})
	if result != nil && err == nil {
		result.published = true
	}
	return err
}

func (c *Controller) runManagedHTTPS(ctx context.Context, enrollment Enrollment, work installationHTTPSWork) error {
	managed, active, workload := enrollment.installationManagedHTTPS, work.active, work.workload
	components := active.target.GetCurrent().GetSpec().GetComponents()
	if managed == nil || !enrollment.installationInitialWorkload || enrollment.installationPair != active.pair ||
		len(enrollment.Owners) != 1 || len(components) != 1 || enrollment.Owners[0].Scope != workload.Scope ||
		enrollment.Owners[0].OrdinaryWorkloadComponentID != workload.ComponentID {
		return errInstallationEnrollment
	}
	if timing := enrollment.installationTiming; timing != nil {
		timing.managedHTTPSStartedAt = time.Now()
		defer func() { timing.managedHTTPS = time.Since(timing.managedHTTPSStartedAt) }()
	}
	attempt, cancel := context.WithDeadline(ctx, workload.ReadyAt.Add(statusevidence.Freshness))
	defer cancel()
	attempt = controllertarget.WithManagedHTTPSProvisioning(attempt, workload.Scope.Address.EnvironmentID)
	checkCurrent := func(check context.Context, openPlan ManagedHTTPSPlanOpening) error {
		if err := attempt.Err(); err != nil {
			return err
		}
		if check == nil {
			return errInstallationEnrollment
		}
		if err := c.checkManagedHTTPSCurrent(check, enrollment, active, openPlan); err != nil {
			return err
		}
		return attempt.Err()
	}
	if err := checkCurrent(attempt, nil); err != nil {
		return err
	}
	observation, err := managed.Reconcile(attempt, workload, checkCurrent)
	if err != nil {
		return err
	}
	if err := checkCurrent(attempt, nil); err != nil {
		return err
	}
	component := components[0]
	if observation.Endpoint == "" || observation.StartedAt.Before(workload.ReadyAt) ||
		observation.CompletedAt.Before(observation.StartedAt) || !c.now().Before(observation.CertificateNotAfter) ||
		!matchesManagedHTTPSCohort(workload.Traffic, observation.Traffic) ||
		observation.Traffic.Port != uint16(component.GetContainerPort()) ||
		observation.Traffic.Service.Namespace != workload.Scope.Address.AccountID {
		return kubeobserve.ErrManagedHTTPSPending
	}
	if managed.Observed != nil {
		return managed.Observed(attempt, workload, observation, checkCurrent)
	}
	return nil
}

func (c *Controller) checkManagedHTTPSCurrent(ctx context.Context, enrollment Enrollment, active snapshot, openPlan ManagedHTTPSPlanOpening) error {
	if openPlan == nil {
		_, err := c.readOpenTarget(ctx, enrollment, active, false)
		return err
	}
	opening, err := c.readSameActiveRevision(ctx, enrollment, active)
	if err != nil {
		return err
	}
	closePlan, err := openPlan(ctx, proto.CloneOf(opening.target))
	if err != nil {
		return err
	}
	if closePlan == nil {
		return errInstallationEnrollment
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := readOpenOwners(ctx, enrollment, active.pair); err != nil {
		return err
	}
	closing, err := c.readSameActiveRevision(ctx, enrollment, active)
	if err != nil {
		return err
	}
	if err := closePlan(ctx, proto.CloneOf(closing.target)); err != nil {
		return err
	}
	return ctx.Err()
}

func matchesManagedHTTPSCohort(basis kubeobserve.ManagedHTTPSTrafficBasis, evidence *kubeobserve.ManagedHTTPSTrafficEvidence) bool {
	if evidence == nil || evidence.Revision != basis.Revision || evidence.ClusterID != basis.ClusterID ||
		evidence.NamespaceUID != basis.NamespaceUID || evidence.DeploymentUID != basis.DeploymentUID ||
		len(evidence.Backends) != len(basis.Pods) {
		return false
	}
	pods := make(map[kubeobserve.UID]kubeobserve.ResourceVersion, len(basis.Pods))
	for _, pod := range basis.Pods {
		pods[pod.UID] = pod.ResourceVersion
	}
	for _, backend := range evidence.Backends {
		uid := kubeobserve.UID(backend.Pod.UID)
		version, found := pods[uid]
		if !found || version != backend.ResourceVersion || backend.Pod.Namespace != evidence.Service.Namespace {
			return false
		}
		delete(pods, uid)
	}
	return len(pods) == 0
}
