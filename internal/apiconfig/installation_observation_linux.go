// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type ordinaryInstallationBinding struct {
	launch     *nativeDeploymentRead
	kubernetes *kubeobserve.RoutedDeploymentReader
	object     workloadfence.Object
}

func (o *nativeWorkloadObservation) ordinarySampler(ctx context.Context, fence *workloadfence.OpenFenceReader,
	pin rolloutbridge.OrdinarySamplePin, scope statusevidence.Scope,
) (*workloadobservation.SnapshotSampler, error) {
	if pin.Address != scope.Address {
		return nil, workloadobservation.ErrLaunchUnavailable
	}
	binding, err := o.bindOrdinaryObservation(ctx, fence, effectreadback.WorkloadProfileQuery{
		InstallationID: pin.InstallationID, Scope: scope, ComponentID: pin.ComponentID,
		Target: store.FenceTarget{Kind: "workloads", TargetID: pin.TargetID},
	})
	if err != nil {
		return nil, err
	}
	return &workloadobservation.SnapshotSampler{
		Key: binding.launch.key, ComponentID: pin.ComponentID, EvidenceTarget: pin.TargetID,
		Authority: binding.launch, Renderer: binding.launch.renderer, ProvePodCollectionContinuity: true,
		OrdinaryDeployment: &workloadobservation.OrdinaryDeploymentObservation{
			Kubernetes: binding.kubernetes, Object: binding.object, ControllerIdentity: fence.ControllerIdentity(),
			Command: installationObservationCommand{fence: fence},
		},
	}, nil
}

type installationObservationCommand struct {
	fence *workloadfence.OpenFenceReader
}

func (r installationObservationCommand) ReadInstalledDeployment(ctx context.Context, q effectreadback.WorkloadFenceQuery,
	want workloadfence.InstalledDeploymentQuery,
) (effectreadback.InstalledDeploymentHead, error) {
	key := r.fence.Key()
	if q.InstallationID != key.InstallationID || q.Target != (store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}) ||
		want.Pair != ordinaryObservationPair(q.Scope) {
		return effectreadback.InstalledDeploymentHead{}, workloadfence.ErrInvalid
	}
	command, err := r.fence.ReadInstalledDeployment(ctx, q.Scope.Address, want)
	if err != nil {
		return effectreadback.InstalledDeploymentHead{}, err
	}
	return effectreadback.InstalledDeploymentHead{Sequence: command.Sequence, Marker: command.Marker}, nil
}

func ordinaryObservationPair(scope statusevidence.Scope) workloadfence.Pair {
	return workloadfence.Pair{Generation: scope.AssignmentGeneration, Revision: scope.SpecRevision,
		TargetsDigest: scope.ProtectedTargetsDigest}
}

func (o *nativeWorkloadObservation) bindOrdinaryObservation(ctx context.Context, fence *workloadfence.OpenFenceReader,
	selection effectreadback.WorkloadProfileQuery,
) (ordinaryInstallationBinding, error) {
	var empty ordinaryInstallationBinding
	workloadobservation.MarkOrdinaryProofStep(ctx, "binding_selection")
	if o == nil || fence == nil || selection.InstallationID != o.installation ||
		selection.Target != (store.FenceTarget{Kind: "workloads", TargetID: o.config.TargetID}) ||
		selection.ProfileID != "" && selection.ProfileID != o.profile.ID ||
		effectreadback.ValidateWorkloadPlanSelection(selection) != nil {
		return empty, workloadobservation.ErrLaunchUnavailable
	}
	key := fence.Key()
	if selection.InstallationID != key.InstallationID || selection.Target.TargetID != key.TargetID {
		return empty, workloadobservation.ErrLaunchUnavailable
	}
	key.Address = selection.Scope.Address
	address := key.Address
	workloadobservation.MarkOrdinaryProofStep(ctx, "binding_open_fence")
	observed, err := fence.Observe(ctx, address, ordinaryObservationPair(selection.Scope))
	identity := observed.WorkloadIdentity
	if err != nil || observed.State != workloadfence.Open || identity.ClusterID != o.cluster {
		workloadobservation.MarkOrdinaryProofFailure(ctx, err)
		return empty, workloadobservation.ErrLaunchUnavailable
	}
	object := workloadfence.Object{ClusterID: identity.ClusterID, Namespace: address.AccountID,
		NamespaceUID: identity.NamespaceUID, Name: address.EnvironmentID, UID: identity.DeploymentUID}
	workloadobservation.MarkOrdinaryProofStep(ctx, "binding_deployment")
	var kubernetes *kubeobserve.RoutedDeploymentReader
	if o.workloadFacts != nil {
		kubernetes, err = o.materialReader.BindObservedDeployment(key, object, kubeobserve.UID(identity.ServiceAccountUID), o.workloadFacts.node)
	} else {
		kubernetes, err = o.materialReader.BindOrdinaryDeployment(key, object, kubeobserve.UID(identity.ServiceAccountUID))
	}
	if err != nil {
		return empty, err
	}
	workloadobservation.MarkOrdinaryProofStep(ctx, "binding_candidates")
	candidates, err := kubernetes.ListCandidatePods(ctx)
	if err != nil {
		return empty, err
	}
	selection.ProfileID = o.profile.ID
	hasReady := false
	for _, pod := range candidates.Pods {
		if pod.DeletionTimestamp != nil || pod.Ready != kubeobserve.ReadyTrue || pod.ServiceAccountName != address.ApplicationID {
			continue
		}
		hasReady = true
		workloadobservation.MarkOrdinaryProofStep(ctx, "binding_admission_witness")
		launch, err := o.resolve(ctx, string(pod.UID))
		if err != nil {
			return empty, err
		}
		if launch != nil && launch.selection == selection && launch.key == key &&
			launch.witness.DeploymentUID == object.UID && launch.witness.NamespaceUID == object.NamespaceUID &&
			launch.witness.ServiceAccountUID == identity.ServiceAccountUID {
			return ordinaryInstallationBinding{launch: launch, kubernetes: kubernetes, object: object}, nil
		}
	}
	if !hasReady {
		return empty, rolloutbridge.ErrOrdinaryNoReadyInstance
	}
	workloadobservation.MarkOrdinaryProofStep(ctx, "binding_witness_scope")
	return empty, workloadobservation.ErrLaunchUnavailable
}

// ordinaryProfiles supplies the status readback's approved metadata using the
// same authoritative declaration, fenced plan and native material verification.
func (o *nativeWorkloadObservation) ordinaryProfiles(fence *workloadfence.OpenFenceReader) effectreadback.WorkloadProfileReader {
	return installationObservationProfiles{native: o, fence: fence}
}

type installationObservationProfiles struct {
	native *nativeWorkloadObservation
	fence  *workloadfence.OpenFenceReader
}

func (r installationObservationProfiles) ReadWorkloadProfile(ctx context.Context, selection effectreadback.WorkloadProfileQuery) (*effectreadback.WorkloadPlan, error) {
	if selection.ProfileID == "" {
		return nil, workloadobservation.ErrLaunchUnavailable
	}
	binding, err := r.native.bindOrdinaryObservation(ctx, r.fence, selection)
	if err != nil {
		return nil, err
	}
	var plan *effectreadback.WorkloadPlan
	err = binding.launch.ObserveActiveLaunch(ctx, binding.launch.key, selection.ComponentID, selection.ProfileID,
		func(_ context.Context, _ *ioriv1.ControllerTarget, approved *effectreadback.WorkloadPlan) error {
			plan = approved
			return nil
		})
	if err != nil {
		return nil, err
	}
	return plan, nil
}
