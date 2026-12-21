// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type kubernetesStatusReadbackConfig struct {
	EvidenceTargetID     string     `json:"evidenceTargetId"`
	WorkloadTargetID     string     `json:"workloadTargetId"`
	WorkloadOwnerID      string     `json:"workloadOwnerId"`
	RouteTargetID        string     `json:"routeTargetId,omitempty"`
	RouteID              string     `json:"routeId,omitempty"`
	RouteVersion         string     `json:"routeVersion,omitempty"`
	Slot                 effectSlot `json:"slot"`
	RouteOwner           ReadOwner  `json:"routeOwner,omitempty"`
	WorkloadCommandOwner *ReadOwner `json:"workloadCommandOwner,omitempty"`
	Timeout              Duration   `json:"timeout"`
}

type kubernetesStatusEvidence struct {
	statusevidence.Authority
	slots map[kubernetesStatusSlot]deploymentStatusVerifier
}

type deploymentStatusVerifier interface {
	verify(context.Context, statusevidence.CurrentWorkload) error
}

type kubernetesStatusSlot struct {
	target                                 store.FenceTarget
	address                                store.Address
	componentID, routeID, routeVersion     string
	clusterID, namespaceUID, deploymentUID string
}

type appliedRolloutReader interface {
	ReadAppliedSlot(context.Context, routeledger.Scope, routeledger.Fence, string) (routeledger.SlotEdit, error)
}

type deploymentReadbackClient interface {
	Observe(context.Context, deploymentReadbackRequest) (deploymentReadbackResponse, error)
}

type routedDeploymentReadback struct {
	scope      deploymentReadbackScope
	route      routeledger.Scope
	workload   workloadfence.Key
	object     workloadfence.Object
	applied    appliedRolloutReader
	kubernetes deploymentReadbackClient
	timeout    time.Duration
}

var (
	_                                   statusevidence.CurrentWorkloadVerifier = (*kubernetesStatusEvidence)(nil)
	errUnavailableDeploymentObservation                                        = errors.New("current Kubernetes workload could not be verified")
)

func (c Config) loadKubernetesStatusReadback(evidence statusevidence.Authority, tasks *controlpull.Queue) (statusevidence.Authority, error) {
	bindings, err := c.fixedDeploymentBindings()
	if err != nil || len(bindings) == 0 {
		return evidence, err
	}
	if tasks == nil {
		return nil, errUnavailableDeploymentObservation
	}
	verifier := &kubernetesStatusEvidence{
		Authority: evidence, slots: make(map[kubernetesStatusSlot]deploymentStatusVerifier, len(bindings)),
	}
	for _, b := range bindings {
		var reader deploymentStatusVerifier
		if b.cfg.WorkloadCommandOwner != nil {
			reader, err = b.cfg.openOrdinary(b.scope, b.key, b.object, b.client(tasks))
		} else {
			reader, err = b.cfg.openRouted(b.scope, b.key, b.object, b.client(tasks))
		}
		if err != nil {
			return nil, err
		}
		verifier.slots[b.slot] = reader
	}
	return verifier, nil
}

func (cfg kubernetesStatusReadbackConfig) deploymentPin(installation string) (deploymentReadbackScope, workloadfence.Key, workloadfence.Object, error) {
	slot := cfg.Slot
	address := store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}
	scope := deploymentReadbackScope{
		InstallationID: installation, TargetID: cfg.WorkloadTargetID,
		AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ComponentID: slot.ComponentID, ClusterID: slot.ClusterID,
	}
	budget := cfg.Timeout.Value()
	if !scope.valid() || !jwsv1.ValidID(cfg.WorkloadOwnerID) || !jwsv1.ValidID(slot.DeploymentUID) ||
		!jwsv1.ValidID(slot.ServiceAccountUID) || len(slot.SelectorLabels) == 0 ||
		!jwsv1.ValidID(slot.NamespaceUID) || !jwsv1.ValidID(slot.DeploymentName) || budget <= 0 || budget > 3*time.Second {
		return deploymentReadbackScope{}, workloadfence.Key{}, workloadfence.Object{},
			errors.New("Kubernetes status readback requires an exact pinned Deployment slot and timeout up to 3s")
	}
	key := workloadfence.Key{InstallationID: installation, OwnerID: cfg.WorkloadOwnerID, TargetID: cfg.WorkloadTargetID, Address: address}
	object := workloadfence.Object{ClusterID: slot.ClusterID, Namespace: slot.AccountID, NamespaceUID: slot.NamespaceUID,
		Name: slot.DeploymentName, UID: slot.DeploymentUID}
	return scope, key, object, nil
}

func (cfg kubernetesStatusReadbackConfig) openRouted(scope deploymentReadbackScope, key workloadfence.Key,
	object workloadfence.Object, kubernetes deploymentReadbackClient) (routedDeploymentReadback, error) {
	route := routeledger.Scope{InstallationID: key.InstallationID, TargetID: cfg.RouteTargetID,
		RouteID: cfg.RouteID, RouteVersion: cfg.RouteVersion, Address: key.Address}
	if !route.Valid() || kubernetes == nil {
		return routedDeploymentReadback{}, errors.New("Kubernetes status readback requires a pinned Deployment slot and route")
	}
	budget := cfg.Timeout.Value()
	routeTransport, err := loadWorkloadOwnerTransport(cfg.RouteOwner, budget, cfg.RouteOwner.PeerURI)
	if err != nil {
		return routedDeploymentReadback{}, err
	}
	applied, err := rolloutbridge.NewAppliedClient(routeTransport)
	if err != nil {
		return routedDeploymentReadback{}, err
	}
	return routedDeploymentReadback{
		scope: scope, route: route, timeout: budget, applied: applied, kubernetes: kubernetes,
		workload: key, object: object,
	}, nil
}

func (e *kubernetesStatusEvidence) VerifyCurrentWorkload(ctx context.Context, query statusevidence.CurrentWorkload) error {
	if len(query.Point.Instances) == 0 {
		return errUnavailableDeploymentObservation
	}
	instance := query.Point.Instances[0]
	reader, ok := e.slots[kubernetesStatusSlot{
		target: query.Point.Target, address: query.Scope.Address, componentID: query.ComponentID,
		routeID: query.RouteID, routeVersion: query.RouteVersion,
		clusterID: instance.Backend.ClusterID, namespaceUID: instance.Backend.NamespaceUID, deploymentUID: instance.WorkloadUID,
	}]
	if !ok || reader == nil {
		return errUnavailableDeploymentObservation
	}
	return reader.verify(ctx, query)
}

func (r routedDeploymentReadback) verify(ctx context.Context, query statusevidence.CurrentWorkload) error {
	point, scope := query.Point, query.Scope
	if scope.Address != r.route.Address || query.ComponentID != r.scope.ComponentID ||
		query.RouteID != r.route.RouteID || query.RouteVersion != r.route.RouteVersion ||
		query.RouteTarget != (store.FenceTarget{Kind: "routes", TargetID: r.route.TargetID}) ||
		!slices.Contains(query.ProtectedTargets, store.FenceTarget{Kind: "routes", TargetID: r.route.TargetID}) ||
		!slices.Contains(query.ProtectedTargets, store.FenceTarget{Kind: "workloads", TargetID: r.workload.TargetID}) || point.SlotEpoch < 1 {
		return errUnavailableDeploymentObservation
	}
	request, ready, err := prepareDeploymentReadback(query, r.scope, r.object)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	fence := routeledger.Fence{Generation: scope.AssignmentGeneration, Revision: scope.SpecRevision,
		TargetsDigest: scope.ProtectedTargetsDigest, ControllerID: query.ControllerSubjectID}
	edit, err := r.applied.ReadAppliedSlot(ctx, r.route, fence, r.workload.TargetID)
	if err != nil || edit.Fence != fence || edit.Epoch != point.SlotEpoch {
		return errUnavailableDeploymentObservation
	}
	request.CommandMarker, err = workloadfence.RoutedCommandMarker(r.workload, r.object, query.ComponentID,
		workloadfence.RouteReservation{Scope: r.route, Edit: edit})
	if err != nil {
		return errUnavailableDeploymentObservation
	}
	pods, err := observeDeployment(ctx, r.kubernetes, r.object, request)
	if err != nil {
		return err
	}
	// A successor can reserve another edit under the same fence while
	// Kubernetes still serves the old Deployment and Ready Pods.
	closing, err := r.applied.ReadAppliedSlot(ctx, r.route, fence, r.workload.TargetID)
	if err != nil || closing != edit || ctx.Err() != nil {
		return errUnavailableDeploymentObservation
	}
	return matchDeploymentReadyPods(pods, ready)
}

func prepareDeploymentReadback(query statusevidence.CurrentWorkload, scope deploymentReadbackScope, object workloadfence.Object) (
	deploymentReadbackRequest, map[string]bool, error) {
	point := query.Point
	if point.Kind != statusevidence.KindInstances || point.Result != statusevidence.Confirmed || point.ValidFrom.IsZero() ||
		query.ObservedAt.Before(point.ValidFrom) || query.ObservedAt.After(point.ValidThrough) ||
		query.Replicas < 1 || len(point.Instances) != int(query.Replicas) {
		return deploymentReadbackRequest{}, nil, errUnavailableDeploymentObservation
	}
	image, err := spec.ParseImage(query.DeclaredImage)
	if err != nil {
		return deploymentReadbackRequest{}, nil, errUnavailableDeploymentObservation
	}
	first := point.Instances[0]
	request := deploymentReadbackRequest{
		Version: 1, Scope: scope, Generation: query.Scope.AssignmentGeneration, Revision: query.Scope.SpecRevision,
		Replicas: int64(query.Replicas), LaunchPlanDigest: first.LaunchPlanDigest, ProfileDigest: first.ProfileDigest,
		ManifestReference: image.Registry + "/" + image.Repository + "@" + first.RuntimeImageDigest,
	}
	ready := make(map[string]bool, len(point.Instances))
	for _, instance := range point.Instances {
		if !instance.Ready || instance.Generation != request.Generation || instance.Revision != request.Revision ||
			instance.ImageDigest != image.Digest || instance.RuntimeImageDigest != first.RuntimeImageDigest ||
			!statusevidence.ValidRuntimeImage(image.Digest, instance.RuntimeImageDigest, instance.RuntimeImageVerified) ||
			instance.Backend.ClusterID != object.ClusterID || instance.Backend.NamespaceUID != object.NamespaceUID ||
			instance.WorkloadUID != object.UID || instance.InstanceID != instance.Backend.PodUID ||
			!jwsv1.ValidID(instance.InstanceID) || ready[instance.InstanceID] ||
			instance.LaunchPlanDigest != request.LaunchPlanDigest || instance.ProfileDigest != request.ProfileDigest {
			return deploymentReadbackRequest{}, nil, errUnavailableDeploymentObservation
		}
		ready[instance.InstanceID] = true
	}
	if !deploymentReadbackDigest.MatchString(request.LaunchPlanDigest) || !deploymentReadbackDigest.MatchString(request.ProfileDigest) {
		return deploymentReadbackRequest{}, nil, errUnavailableDeploymentObservation
	}
	return request, ready, nil
}

func observeDeployment(ctx context.Context, kubernetes deploymentReadbackClient, object workloadfence.Object,
	request deploymentReadbackRequest) ([]deploymentReadbackPod, error) {
	started := time.Now()
	response, err := kubernetes.Observe(ctx, request)
	if err != nil || ctx.Err() != nil {
		return nil, errUnavailableDeploymentObservation
	}
	observedAt, err := time.Parse(time.RFC3339Nano, response.ObservedAt)
	if err != nil || observedAt.Before(started.Add(-statusevidence.MaxFutureSkew)) ||
		observedAt.After(time.Now().Add(statusevidence.MaxFutureSkew)) ||
		response.Version != request.Version || response.Scope != request.Scope || response.Ordinary != request.Ordinary ||
		response.Generation != request.Generation || response.Revision != request.Revision ||
		response.CommandMarker != request.CommandMarker ||
		response.ManifestReference != request.ManifestReference || response.LaunchPlanDigest != request.LaunchPlanDigest ||
		response.ProfileDigest != request.ProfileDigest || string(response.NamespaceUID) != object.NamespaceUID ||
		string(response.DeploymentUID) != object.UID || response.DeploymentResourceVersion == "" ||
		response.ReplicaSetUID == "" || response.ReplicaSetResourceVersion == "" || len(response.Pods) != int(request.Replicas) {
		return nil, errUnavailableDeploymentObservation
	}
	seen := make(map[string]bool, len(response.Pods))
	for _, pod := range response.Pods {
		id := string(pod.UID)
		if !jwsv1.ValidID(id) || pod.ResourceVersion == "" || seen[id] {
			return nil, errUnavailableDeploymentObservation
		}
		seen[id] = true
	}
	return response.Pods, nil
}

func matchDeploymentReadyPods(pods []deploymentReadbackPod, ready map[string]bool) error {
	for _, pod := range pods {
		if !pod.Ready || !ready[string(pod.UID)] {
			return statusevidence.ErrCurrentWorkloadMismatch
		}
	}
	return nil
}
