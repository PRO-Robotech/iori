// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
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

// ManagedHTTPSReconciler uses checkCurrent before each external mutation.
type ManagedHTTPSReconciler func(ctx context.Context, workload ManagedHTTPSWorkload,
	checkCurrent func(context.Context) error,
) (kubeobserve.ManagedHTTPSObservation, error)

// InstallationManagedHTTPS provisions and observes managed HTTPS for one
// installed web workload. Observed may consume a successful observation after
// the controller rechecks authority and the Kubernetes backend proof.
type InstallationManagedHTTPS struct {
	Reconcile ManagedHTTPSReconciler
	Observed  func(ctx context.Context, workload ManagedHTTPSWorkload, observation kubeobserve.ManagedHTTPSObservation) error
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
	if component.GetKind() != "web" || component.GetRoute() != nil ||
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
	attempt, cancel := context.WithDeadline(ctx, at.Add(statusevidence.Freshness))
	defer cancel()
	attempt = controllertarget.WithManagedHTTPSProvisioning(attempt, owner.Address.EnvironmentID)
	checkCurrent := func(check context.Context) error {
		if err := attempt.Err(); err != nil {
			return err
		}
		if check == nil {
			return errInstallationEnrollment
		}
		if _, err := c.readOpenTarget(check, enrollment, active, false); err != nil {
			return err
		}
		return attempt.Err()
	}
	if err := checkCurrent(attempt); err != nil {
		return err
	}
	observation, err := managed.Reconcile(attempt, workload, checkCurrent)
	if err != nil {
		return err
	}
	if err := checkCurrent(attempt); err != nil {
		return err
	}
	if observation.Endpoint == "" || observation.StartedAt.Before(at) ||
		observation.CompletedAt.Before(observation.StartedAt) || !c.now().Before(observation.CertificateNotAfter) ||
		!matchesManagedHTTPSCohort(traffic, observation.Traffic) ||
		observation.Traffic.Port != uint16(component.GetContainerPort()) ||
		observation.Traffic.Service.Namespace != owner.Address.AccountID {
		return kubeobserve.ErrManagedHTTPSPending
	}
	if managed.Observed != nil {
		return managed.Observed(attempt, workload, observation)
	}
	return nil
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
