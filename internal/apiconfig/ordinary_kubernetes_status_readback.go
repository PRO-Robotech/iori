// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type installedDeploymentReader interface {
	ReadInstalledDeployment(context.Context, effectreadback.WorkloadFenceQuery,
		workloadfence.InstalledDeploymentQuery) (effectreadback.InstalledDeploymentHead, error)
}

type ordinaryDeploymentReadback struct {
	scope      deploymentReadbackScope
	workload   workloadfence.Key
	object     workloadfence.Object
	command    installedDeploymentReader
	kubernetes deploymentReadbackClient
	timeout    time.Duration
}

func (cfg kubernetesStatusReadbackConfig) openOrdinary(scope deploymentReadbackScope, key workloadfence.Key,
	object workloadfence.Object) (ordinaryDeploymentReadback, error) {
	owner := *cfg.WorkloadCommandOwner
	if cfg.RouteTargetID != "" || cfg.RouteID != "" || cfg.RouteVersion != "" || cfg.RouteOwner != (ReadOwner{}) ||
		owner.PeerURI == cfg.KubernetesOwner.PeerURI {
		return ordinaryDeploymentReadback{}, errors.New("ordinary Kubernetes status readback requires a dedicated workload command owner and no route")
	}
	budget := cfg.Timeout.Value()
	kubeTransport, err := loadWorkloadOwnerTransport(cfg.KubernetesOwner, budget, cfg.KubernetesOwner.PeerURI, owner.PeerURI)
	if err != nil {
		return ordinaryDeploymentReadback{}, err
	}
	commandTransport, err := loadWorkloadOwnerTransport(owner, budget, cfg.KubernetesOwner.PeerURI, owner.PeerURI,
		kubeTransport.ClientCertificate.Leaf.URIs[0].String())
	if err != nil {
		return ordinaryDeploymentReadback{}, err
	}
	command, err := effectreadback.NewWorkloadFenceClient(effectreadback.WorkloadPlanConfig{InstallationID: key.InstallationID,
		Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}, Owner: commandTransport})
	if err != nil {
		return ordinaryDeploymentReadback{}, err
	}
	kubernetes, err := newDeploymentReadbackClient(kubeTransport)
	if err != nil {
		return ordinaryDeploymentReadback{}, err
	}
	return ordinaryDeploymentReadback{scope: scope, workload: key, object: object,
		command: command, kubernetes: kubernetes, timeout: budget}, nil
}

func (r ordinaryDeploymentReadback) verify(ctx context.Context, query statusevidence.CurrentWorkload) error {
	target := store.FenceTarget{Kind: "workloads", TargetID: r.workload.TargetID}
	if r.command == nil || r.kubernetes == nil || query.Scope.Address != r.workload.Address ||
		query.ComponentID != r.scope.ComponentID || query.RouteID != "" || query.RouteVersion != "" ||
		query.RouteTarget != (store.FenceTarget{}) || query.Point.SlotEpoch != 0 ||
		!slices.Contains(query.ProtectedTargets, target) || !slices.Contains(query.ProtectedTargets, query.Point.Target) {
		return errUnavailableDeploymentObservation
	}
	request, ready, err := prepareDeploymentReadback(query, r.scope, r.object)
	if err != nil {
		return err
	}
	request.Ordinary = true
	fence := effectreadback.WorkloadFenceQuery{InstallationID: r.workload.InstallationID, Scope: query.Scope, Target: target}
	installed := workloadfence.InstalledDeploymentQuery{
		Pair:   workloadfence.Pair{Generation: request.Generation, Revision: request.Revision, TargetsDigest: query.Scope.ProtectedTargetsDigest},
		Object: r.object, OwnerID: r.workload.OwnerID, ControllerIdentity: query.ControllerSubjectID, ComponentID: query.ComponentID, Replicas: query.Replicas,
		LaunchPlanDigest: request.LaunchPlanDigest, ProfileDigest: request.ProfileDigest,
		DeclaredImage: query.DeclaredImage, ManifestReference: request.ManifestReference,
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	opening, err := r.command.ReadInstalledDeployment(ctx, fence, installed)
	if err != nil || opening.Sequence <= 0 || opening.Marker == "" {
		return errUnavailableDeploymentObservation
	}
	request.CommandMarker = opening.Marker
	pods, err := observeDeployment(ctx, r.kubernetes, r.object, request)
	if err != nil {
		return err
	}
	closing, err := r.command.ReadInstalledDeployment(ctx, fence, installed)
	if err != nil || closing != opening || ctx.Err() != nil {
		return errUnavailableDeploymentObservation
	}
	return matchDeploymentReadyPods(pods, ready)
}
