// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type kubernetesStatusReadbackConfig struct {
	EvidenceTargetID string     `json:"evidenceTargetId"`
	WorkloadTargetID string     `json:"workloadTargetId"`
	WorkloadOwnerID  string     `json:"workloadOwnerId"`
	RouteTargetID    string     `json:"routeTargetId"`
	RouteID          string     `json:"routeId"`
	RouteVersion     string     `json:"routeVersion"`
	Slot             effectSlot `json:"slot"`
	KubernetesOwner  ReadOwner  `json:"kubernetesOwner"`
	RouteOwner       ReadOwner  `json:"routeOwner"`
	Timeout          Duration   `json:"timeout"`
}

type kubernetesStatusEvidence struct {
	statusevidence.Authority
	slots map[kubernetesStatusSlot]routedDeploymentReadback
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
	Post(context.Context, []byte) ([]byte, error)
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

func (c Config) loadKubernetesStatusReadback(evidence statusevidence.Authority) (statusevidence.Authority, error) {
	settings := c.Platform.Evidence
	if len(settings.KubernetesReadback) == 0 {
		return evidence, nil
	}
	targets := make(map[store.FenceTarget]bool, len(settings.Targets))
	for _, item := range settings.Targets {
		targets[store.FenceTarget{Kind: item.Kind, TargetID: item.TargetID}] = true
	}
	verifier := &kubernetesStatusEvidence{
		Authority: evidence, slots: make(map[kubernetesStatusSlot]routedDeploymentReadback, len(settings.KubernetesReadback)),
	}
	for _, cfg := range settings.KubernetesReadback {
		target := store.FenceTarget{Kind: "workloads", TargetID: cfg.EvidenceTargetID}
		workload := store.FenceTarget{Kind: "workloads", TargetID: cfg.WorkloadTargetID}
		route := store.FenceTarget{Kind: "routes", TargetID: cfg.RouteTargetID}
		if !targets[target] || !targets[workload] || !targets[route] {
			return nil, errors.New("Kubernetes readback requires installed evidence, workload and route targets")
		}
		reader, err := cfg.open(c.InstallationID)
		if err != nil {
			return nil, err
		}
		slot := kubernetesStatusSlot{
			target: target, address: reader.route.Address, componentID: reader.scope.ComponentID,
			routeID: reader.route.RouteID, routeVersion: reader.route.RouteVersion,
			clusterID: reader.object.ClusterID, namespaceUID: reader.object.NamespaceUID, deploymentUID: reader.object.UID,
		}
		if _, duplicate := verifier.slots[slot]; duplicate {
			return nil, errors.New("duplicate Kubernetes readback binding for one routed Deployment")
		}
		verifier.slots[slot] = reader
	}
	return verifier, nil
}

func (cfg kubernetesStatusReadbackConfig) open(installation string) (routedDeploymentReadback, error) {
	slot := cfg.Slot
	address := store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}
	scope := deploymentReadbackScope{
		InstallationID: installation, TargetID: cfg.WorkloadTargetID,
		AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ComponentID: slot.ComponentID, ClusterID: slot.ClusterID,
	}
	route := routeledger.Scope{
		InstallationID: installation, TargetID: cfg.RouteTargetID, RouteID: cfg.RouteID, RouteVersion: cfg.RouteVersion, Address: address,
	}
	budget := cfg.Timeout.Value()
	if !scope.valid() || !route.Valid() || !jwsv1.ValidID(cfg.WorkloadOwnerID) || !jwsv1.ValidID(slot.DeploymentUID) ||
		!jwsv1.ValidID(slot.NamespaceUID) || !jwsv1.ValidID(slot.DeploymentName) || budget <= 0 || budget > 3*time.Second ||
		cfg.KubernetesOwner.PeerURI == cfg.RouteOwner.PeerURI {
		return routedDeploymentReadback{}, errors.New("Kubernetes status readback requires a pinned Deployment slot, a route and distinct owner peers")
	}
	kubeTransport, err := loadWorkloadOwnerTransport(cfg.KubernetesOwner, budget, cfg.KubernetesOwner.PeerURI, cfg.RouteOwner.PeerURI)
	if err != nil {
		return routedDeploymentReadback{}, err
	}
	routeTransport, err := loadWorkloadOwnerTransport(cfg.RouteOwner, budget, cfg.KubernetesOwner.PeerURI, cfg.RouteOwner.PeerURI,
		kubeTransport.ClientCertificate.Leaf.URIs[0].String())
	if err != nil {
		return routedDeploymentReadback{}, err
	}
	kubeTransport.Path = deploymentReadbackPath
	kubeTransport.RequestLimit, kubeTransport.ResponseLimit = 8<<10, 64<<10
	kubeTransport.MinTLSVersion = tls.VersionTLS13
	kubernetes, err := ownerhttp.New(kubeTransport)
	if err != nil {
		return routedDeploymentReadback{}, err
	}
	applied, err := rolloutbridge.NewAppliedClient(routeTransport)
	if err != nil {
		return routedDeploymentReadback{}, err
	}
	return routedDeploymentReadback{
		scope: scope, route: route, timeout: budget, applied: applied, kubernetes: kubernetes,
		workload: workloadfence.Key{InstallationID: installation, OwnerID: cfg.WorkloadOwnerID, TargetID: cfg.WorkloadTargetID, Address: address},
		object: workloadfence.Object{ClusterID: slot.ClusterID, Namespace: slot.AccountID, NamespaceUID: slot.NamespaceUID,
			Name: slot.DeploymentName, UID: slot.DeploymentUID},
	}, nil
}

func (e *kubernetesStatusEvidence) VerifyCurrentWorkload(ctx context.Context, query statusevidence.CurrentWorkload) error {
	if query.RouteID == "" && query.RouteVersion == "" {
		return nil
	}
	if len(query.Point.Instances) == 0 {
		return errUnavailableDeploymentObservation
	}
	instance := query.Point.Instances[0]
	reader, ok := e.slots[kubernetesStatusSlot{
		target: query.Point.Target, address: query.Scope.Address, componentID: query.ComponentID,
		routeID: query.RouteID, routeVersion: query.RouteVersion,
		clusterID: instance.Backend.ClusterID, namespaceUID: instance.Backend.NamespaceUID, deploymentUID: instance.WorkloadUID,
	}]
	if !ok {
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
		!slices.Contains(query.ProtectedTargets, store.FenceTarget{Kind: "workloads", TargetID: r.workload.TargetID}) ||
		point.Kind != statusevidence.KindInstances || point.Result != statusevidence.Confirmed || point.ValidFrom.IsZero() ||
		query.ObservedAt.Before(point.ValidFrom) || query.ObservedAt.After(point.ValidThrough) || point.SlotEpoch < 1 ||
		query.Replicas < 1 || len(point.Instances) != int(query.Replicas) {
		return errUnavailableDeploymentObservation
	}
	image, err := spec.ParseImage(query.DeclaredImage)
	if err != nil {
		return errUnavailableDeploymentObservation
	}
	first := point.Instances[0]
	request := deploymentReadbackRequest{
		Version: 1, Scope: r.scope, Generation: scope.AssignmentGeneration, Revision: scope.SpecRevision,
		Replicas: int64(query.Replicas), LaunchPlanDigest: first.LaunchPlanDigest, ProfileDigest: first.ProfileDigest,
		ManifestReference: image.Registry + "/" + image.Repository + "@" + first.RuntimeImageDigest,
	}
	ready := make(map[string]bool, len(point.Instances))
	for _, instance := range point.Instances {
		if !instance.Ready || instance.Generation != request.Generation || instance.Revision != request.Revision ||
			instance.ImageDigest != image.Digest || instance.RuntimeImageDigest != first.RuntimeImageDigest ||
			!statusevidence.ValidRuntimeImage(image.Digest, instance.RuntimeImageDigest, instance.RuntimeImageVerified) ||
			instance.Backend.ClusterID != r.object.ClusterID || instance.Backend.NamespaceUID != r.object.NamespaceUID ||
			instance.WorkloadUID != r.object.UID || instance.InstanceID != instance.Backend.PodUID ||
			!jwsv1.ValidID(instance.InstanceID) || ready[instance.InstanceID] ||
			instance.LaunchPlanDigest != request.LaunchPlanDigest || instance.ProfileDigest != request.ProfileDigest {
			return errUnavailableDeploymentObservation
		}
		ready[instance.InstanceID] = true
	}
	if !deploymentReadbackDigest.MatchString(request.LaunchPlanDigest) || !deploymentReadbackDigest.MatchString(request.ProfileDigest) {
		return errUnavailableDeploymentObservation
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
	rawRequest, err := json.Marshal(request)
	if err != nil {
		return errUnavailableDeploymentObservation
	}
	started := time.Now()
	raw, err := r.kubernetes.Post(ctx, rawRequest)
	var response deploymentReadbackResponse
	if err != nil || decodeStrictJSON(raw, &response, "deployment readback response") != nil || ctx.Err() != nil {
		return errUnavailableDeploymentObservation
	}
	observedAt, err := time.Parse(time.RFC3339Nano, response.ObservedAt)
	if err != nil || observedAt.Before(started.Add(-statusevidence.MaxFutureSkew)) ||
		observedAt.After(time.Now().Add(statusevidence.MaxFutureSkew)) ||
		response.Version != request.Version || response.Scope != request.Scope ||
		response.Generation != request.Generation || response.Revision != request.Revision ||
		response.CommandMarker != request.CommandMarker ||
		response.ManifestReference != request.ManifestReference || response.LaunchPlanDigest != request.LaunchPlanDigest ||
		response.ProfileDigest != request.ProfileDigest || string(response.NamespaceUID) != r.object.NamespaceUID ||
		string(response.DeploymentUID) != r.object.UID || response.DeploymentResourceVersion == "" ||
		response.ReplicaSetUID == "" || response.ReplicaSetResourceVersion == "" || len(response.Pods) != int(request.Replicas) {
		return errUnavailableDeploymentObservation
	}
	seen := make(map[string]bool, len(response.Pods))
	for _, pod := range response.Pods {
		id := string(pod.UID)
		if !jwsv1.ValidID(id) || pod.ResourceVersion == "" || seen[id] {
			return errUnavailableDeploymentObservation
		}
		seen[id] = true
	}
	// A successor can reserve another edit under the same fence while
	// Kubernetes still serves the old Deployment and Ready Pods.
	closing, err := r.applied.ReadAppliedSlot(ctx, r.route, fence, r.workload.TargetID)
	if err != nil || closing != edit || ctx.Err() != nil {
		return errUnavailableDeploymentObservation
	}
	for _, pod := range response.Pods {
		if !pod.Ready || !ready[string(pod.UID)] {
			return statusevidence.ErrCurrentWorkloadMismatch
		}
	}
	return nil
}
