// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// InstalledDeploymentReader reads the active, committed workload command
// independently of Kubernetes.
type InstalledDeploymentReader interface {
	ReadInstalledDeployment(context.Context, effectreadback.WorkloadFenceQuery,
		workloadfence.InstalledDeploymentQuery) (effectreadback.InstalledDeploymentHead, error)
}

// OrdinaryDeploymentObservation samples a Deployment using the trusted
// Kubernetes API and kubelet. The installation reserves its selector and
// controller references and trusts the pinned delivery init and launcher.
type OrdinaryDeploymentObservation struct {
	Kubernetes         *kubeobserve.RoutedDeploymentReader
	Command            InstalledDeploymentReader
	Object             workloadfence.Object
	ControllerIdentity string
}

type ordinarySnapshotRead struct {
	identity       ordinaryDeploymentIdentity
	podListOpening kubeobserve.ResourceVersion
}

type ordinaryDeploymentIdentity struct {
	command                   effectreadback.InstalledDeploymentHead
	deploymentUID             kubeobserve.UID
	deploymentResourceVersion kubeobserve.ResourceVersion
	replicaSetUID             kubeobserve.UID
	replicaSetResourceVersion kubeobserve.ResourceVersion
	serviceAccountUID         kubeobserve.UID
}

func (s *SnapshotSampler) readClosingOrdinary(ctx context.Context, first snapshotRead) (snapshotRead, error) {
	last, err := s.read(ctx, first.profileID, nil)
	if err != nil {
		return snapshotRead{}, err
	}
	MarkOrdinaryProofStep(ctx, "closing_workload_identity")
	if !first.sameWorkload(last) {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	MarkOrdinaryProofStep(ctx, "pod_collection_continuity")
	from, through := first.ordinary.podListOpening, last.resourceVersion
	if from == "" || through == "" {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	if from != through {
		if !s.ProvePodCollectionContinuity {
			return snapshotRead{}, ErrLaunchUnavailable
		}
		if err := s.OrdinaryDeployment.Kubernetes.ProvePodCollectionUnchanged(ctx, from, through); err != nil {
			MarkOrdinaryProofFailure(ctx, err)
			return snapshotRead{}, ErrLaunchUnavailable
		}
	}
	return last, nil
}

func (s *SnapshotSampler) observeOrdinary(ctx context.Context, target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) (snapshotRead, error) {
	MarkOrdinaryProofStep(ctx, "declared_workload")
	if plan == nil || plan.ComponentID != s.ComponentID || !hasEvidenceTarget(target, s.EvidenceTarget) {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	component, imageDigest, fingerprint, err := launchComponent(target, s.ComponentID)
	if err != nil || component.GetRoute() != nil {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	// Without an app probe the kubelet can mark the launcher Ready before it
	// loads the selected values. Its Running state suffices only for an
	// unbound worker whose declaration omits readiness.
	MarkOrdinaryProofStep(ctx, "readiness_contract")
	unprobedWorker := component.GetReadinessProbe() == nil && component.GetKind() == "worker" && len(component.GetBindings()) == 0
	if component.GetReadinessProbe() == nil && !unprobedWorker {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	MarkOrdinaryProofStep(ctx, "rendered_launch")
	change, approved, err := s.Renderer.RenderBaselineLaunch(ctx, s.Key, target, plan)
	if err != nil {
		MarkOrdinaryProofFailure(ctx, err)
		return snapshotRead{}, ErrLaunchUnavailable
	}
	_, changeDigest, err := workloadfence.NormalizeChange(change)
	if err != nil {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	MarkOrdinaryProofStep(ctx, "installed_deployment_binding")
	reader := s.OrdinaryDeployment
	object := reader.Object
	serviceAccount := s.Key.Address.ApplicationID
	pin := kubeobserve.DeploymentProvenancePin{Name: object.Name, UID: kubeobserve.UID(object.UID),
		ServiceAccountName: serviceAccount, ServiceAccountUID: kubeobserve.UID(plan.ServiceAccountUID)}
	if object.Namespace != s.Key.Address.AccountID || object.ClusterID != plan.ClusterID || object.NamespaceUID != plan.NamespaceUID ||
		!approved.IsDeployment(object.Name, object.UID) ||
		!reader.Kubernetes.Matches(object.ClusterID, object.Namespace, kubeobserve.UID(object.NamespaceUID), pin, approved.SelectorLabels()) {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	repository, manifest, config := approved.OCI()
	if repository == "" || manifest == "" || config == "" || manifest == config {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	reference := repository + "@" + manifest
	fence := effectreadback.WorkloadFenceQuery{InstallationID: s.Key.InstallationID, Scope: plan.Scope, Target: plan.Target}
	installed := workloadfence.InstalledDeploymentQuery{
		Pair: workloadfence.Pair{Generation: plan.Scope.AssignmentGeneration, Revision: plan.Scope.SpecRevision,
			TargetsDigest: plan.Scope.ProtectedTargetsDigest},
		Object: object, OwnerID: s.Key.OwnerID, ControllerIdentity: reader.ControllerIdentity, ComponentID: s.ComponentID,
		Replicas: change.Replicas, LaunchPlanDigest: plan.LaunchPlanDigest, ProfileDigest: plan.ProfileDigest, ChangeDigest: changeDigest,
		DeclaredImage: component.GetImage(), ManifestReference: reference,
	}
	MarkOrdinaryProofStep(ctx, "installed_command_open")
	opening, err := reader.Command.ReadInstalledDeployment(ctx, fence, installed)
	if err != nil || opening.Sequence <= 0 || opening.Marker == "" {
		MarkOrdinaryProofFailure(ctx, err)
		return snapshotRead{}, ErrLaunchUnavailable
	}
	MarkOrdinaryProofStep(ctx, "kubernetes_proof_query")
	observation, err := reader.Kubernetes.Observe(ctx, kubeobserve.RoutedDeploymentQuery{
		CommandMarker: opening.Marker, Replicas: change.Replicas, ManifestReference: reference,
		Annotations: map[string]string{
			deploymentrender.GenerationAnnotation:    strconv.FormatInt(plan.Scope.AssignmentGeneration, 10),
			deploymentrender.RevisionAnnotation:      strconv.FormatInt(plan.Scope.SpecRevision, 10),
			deploymentrender.ProfileAnnotation:       plan.ProfileID,
			deploymentrender.LaunchPlanAnnotation:    plan.LaunchPlanDigest,
			deploymentrender.ProfileDigestAnnotation: plan.ProfileDigest,
		},
		Ordinary: &kubeobserve.OrdinaryDeploymentProof{RenderedTemplate: change.Template, VerifyPod: approved.VerifyPod,
			VerifyImageConfig:   s.Renderer.ConfigVerifier(ctx, approved),
			AllowUnprobedWorker: unprobedWorker,
			ReportStep:          func(step string) { MarkOrdinaryProofStep(ctx, step) }},
	})
	if err != nil {
		MarkOrdinaryProofFailure(ctx, err)
		return snapshotRead{}, ErrLaunchUnavailable
	}
	MarkOrdinaryProofStep(ctx, "installed_command_close")
	closing, err := reader.Command.ReadInstalledDeployment(ctx, fence, installed)
	if err != nil || closing != opening || ctx.Err() != nil {
		MarkOrdinaryProofFailure(ctx, err)
		return snapshotRead{}, ErrLaunchUnavailable
	}
	MarkOrdinaryProofStep(ctx, "native_instance_result")
	population := make([]snapshotPod, 0, len(observation.Cohort))
	for _, pod := range observation.Cohort {
		condition := kubeobserve.ReadyFalse
		if pod.Ready {
			condition = kubeobserve.ReadyTrue
		}
		population = append(population, snapshotPod{uid: pod.UID, resourceVersion: pod.ResourceVersion, ready: condition})
	}
	slices.SortFunc(population, func(a, b snapshotPod) int { return strings.Compare(string(a.uid), string(b.uid)) })
	instances := make([]effectreadback.NativeWorkloadInstance, 0, len(observation.Pods))
	ids := make([]string, 0, len(observation.Pods))
	for _, pod := range observation.Pods {
		instance, err := ordinarySnapshotInstance(plan, observation.DeploymentUID, pod, imageDigest, manifest, fingerprint)
		if err != nil {
			return snapshotRead{}, err
		}
		instances = append(instances, instance)
		ids = append(ids, instance.InstanceID)
	}
	slices.Sort(ids)
	slices.SortFunc(instances, func(a, b effectreadback.NativeWorkloadInstance) int {
		return strings.Compare(a.InstanceID, b.InstanceID)
	})
	return snapshotRead{
		clusterID: observation.ClusterID, namespaceUID: string(observation.NamespaceUID), profileID: plan.ProfileID,
		resourceVersion: observation.ClosingPodListVersion, population: population, instances: instances,
		ordinary: ordinarySnapshotRead{podListOpening: observation.OpeningPodListVersion, identity: ordinaryDeploymentIdentity{
			command: opening, deploymentUID: observation.DeploymentUID, deploymentResourceVersion: observation.DeploymentResourceVersion,
			replicaSetUID: observation.ReplicaSetUID, replicaSetResourceVersion: observation.ReplicaSetResourceVersion,
			serviceAccountUID: observation.ServiceAccountUID,
		}},
		selection: effectreadback.WorkloadSelection{InstallationID: s.Key.InstallationID, Scope: plan.Scope, TargetID: s.EvidenceTarget,
			ComponentID: s.ComponentID, InstanceIDs: ids},
	}, nil
}

func ordinarySnapshotInstance(plan *effectreadback.WorkloadPlan, deployment kubeobserve.UID, pod kubeobserve.RoutedDeploymentPod,
	imageDigest, manifest, fingerprint string,
) (effectreadback.NativeWorkloadInstance, error) {
	// Only the already validated, current status and the fingerprint of the
	// admitted shape contribute to the evidence. The protected values stay in
	// the Pod. The sealed init attempts and renderer establish the exact
	// preparation and launcher input, alongside the kubelet Ready signal.
	fact, err := json.Marshal(struct {
		PodShapeDigest string
		App            kubeobserve.ContainerStatus
		Init           []kubeobserve.ContainerStatus
	}{pod.PodShapeDigest, pod.Container, pod.InitContainerStatuses})
	if err != nil {
		return effectreadback.NativeWorkloadInstance{}, ErrLaunchUnavailable
	}
	digest := sha256.Sum256(fact)
	uid := string(pod.UID)
	return effectreadback.NativeWorkloadInstance{
		PodResourceVersion: string(pod.ResourceVersion), NodeUID: string(pod.NodeUID), ContainerID: pod.Container.ContainerID,
		RuntimeStateVersion: "sha256:" + hex.EncodeToString(digest[:]),
		Instance: statusevidence.Instance{InstanceID: uid, ImageDigest: imageDigest, RuntimeImageDigest: manifest,
			AppliedFingerprint: fingerprint, ProfileID: plan.ProfileID, LaunchPlanDigest: plan.LaunchPlanDigest,
			Generation: plan.Scope.AssignmentGeneration, Revision: plan.Scope.SpecRevision, Ready: true, RuntimeImageVerified: true,
			Backend:  statusevidence.Backend{ClusterID: plan.ClusterID, NamespaceUID: plan.NamespaceUID, PodUID: uid},
			Bindings: slices.Clone(plan.Bindings), WorkloadUID: string(deployment)},
	}, nil
}
