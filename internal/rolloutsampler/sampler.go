// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package rolloutsampler joins independently authorized rollout observations.
package rolloutsampler

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

var (
	ErrInvalid     = errors.New("invalid routed workload observation request")
	ErrUnavailable = errors.New("routed workload observation unavailable")
)

const runtimePollInterval = 75 * time.Millisecond

type Config struct {
	Route             routeledger.Scope
	Workload          workloadfence.Key
	Deployment        workloadfence.Object
	EvidenceTargetID  string
	ServiceAccountUID string
	ComponentID       string
	Timeout           time.Duration
}

type AppliedReader interface {
	ReadAppliedSlot(context.Context, routeledger.Scope, routeledger.Fence, string) (routeledger.SlotEdit, error)
}
type PlanReader interface {
	ReadWorkloadPlan(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error)
}
type DeploymentReader interface {
	Observe(context.Context, kubeobserve.RoutedDeploymentQuery) (kubeobserve.RoutedDeploymentObservation, error)
}
type RuntimeReader interface {
	ReadWorkloadSnapshot(context.Context, effectreadback.WorkloadSnapshotQuery) (*effectreadback.WorkloadSnapshot, error)
}
type Publisher interface {
	PublishWorkloadSnapshot(context.Context, effectreadback.WorkloadSnapshot) error
}

type Sampler struct {
	config     Config
	applied    AppliedReader
	plans      PlanReader
	deployment DeploymentReader
	runtime    RuntimeReader
	publisher  Publisher
}

type Request struct {
	Fence            routeledger.Fence
	ProtectedTargets []store.FenceTarget
	Replicas         int32
}

type Observation struct {
	Selection  routeledger.PoolSelection
	SnapshotID string
}

func New(config Config, applied AppliedReader, plans PlanReader, deployment DeploymentReader, runtime RuntimeReader, publisher Publisher) (*Sampler, error) {
	if !config.Route.Valid() || config.Route.InstallationID != config.Workload.InstallationID ||
		config.Route.Address != config.Workload.Address || config.Deployment.Namespace != config.Route.Address.AccountID ||
		config.ServiceAccountUID == "" || config.ComponentID == "" || config.Workload.OwnerID == "" ||
		config.Workload.TargetID == "" || config.EvidenceTargetID == "" || config.Deployment.UID == "" ||
		config.Deployment.ClusterID == "" || config.Deployment.NamespaceUID == "" ||
		config.Timeout <= 0 || config.Timeout > 3*time.Second ||
		applied == nil || plans == nil || deployment == nil || runtime == nil || publisher == nil {
		return nil, ErrInvalid
	}
	return &Sampler{config: config, applied: applied, plans: plans, deployment: deployment, runtime: runtime, publisher: publisher}, nil
}

// Sample publishes only after the applied edit and exact physical replica set
// are stable across an independently attested runtime measurement.
func (s *Sampler) Sample(ctx context.Context, request Request) (Observation, error) {
	cfg := s.config
	targets, digest, ok := store.CanonicalFenceTargets(request.ProtectedTargets)
	evidenceTarget := store.FenceTarget{Kind: "workloads", TargetID: cfg.EvidenceTargetID}
	physicalTarget := store.FenceTarget{Kind: "workloads", TargetID: cfg.Workload.TargetID}
	if !ok || request.Fence.Generation <= 0 || request.Fence.Revision <= 0 || request.Fence.TargetsDigest != digest ||
		request.Replicas < 1 || int(request.Replicas) > routeledger.MaxPoolInstances ||
		!slices.Contains(targets, store.FenceTarget{Kind: "routes", TargetID: cfg.Route.TargetID}) ||
		!slices.Contains(targets, physicalTarget) ||
		!slices.Contains(targets, evidenceTarget) {
		return Observation{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	edit, err := s.applied.ReadAppliedSlot(ctx, cfg.Route, request.Fence, cfg.Workload.TargetID)
	if err != nil || edit.Fence != request.Fence {
		return Observation{}, ErrUnavailable
	}
	marker, err := workloadfence.RoutedCommandMarker(cfg.Workload, cfg.Deployment, cfg.ComponentID,
		workloadfence.RouteReservation{Scope: cfg.Route, Edit: edit})
	if err != nil {
		return Observation{}, ErrUnavailable
	}
	scope := statusevidence.Scope{Address: cfg.Route.Address, AssignmentGeneration: edit.Fence.Generation,
		SpecRevision: edit.Fence.Revision, ProtectedTargetsDigest: digest}
	plan, err := s.plans.ReadWorkloadPlan(ctx, effectreadback.WorkloadPlanQuery{
		Scope: scope, ProtectedTargets: targets, ComponentID: cfg.ComponentID,
	})
	if err != nil || plan == nil || plan.Scope != scope || plan.ComponentID != cfg.ComponentID ||
		plan.Target != physicalTarget || plan.ClusterID != cfg.Deployment.ClusterID ||
		plan.NamespaceUID != cfg.Deployment.NamespaceUID || plan.ServiceAccountUID != cfg.ServiceAccountUID {
		return Observation{}, ErrUnavailable
	}
	kubeQuery := kubeobserve.RoutedDeploymentQuery{
		CommandMarker: marker, Replicas: request.Replicas,
		Annotations: map[string]string{
			deploymentrender.GenerationAnnotation:    strconv.FormatInt(scope.AssignmentGeneration, 10),
			deploymentrender.RevisionAnnotation:      strconv.FormatInt(scope.SpecRevision, 10),
			deploymentrender.ProfileAnnotation:       plan.ProfileID,
			deploymentrender.ProfileDigestAnnotation: plan.ProfileDigest,
			deploymentrender.LaunchPlanAnnotation:    plan.LaunchPlanDigest,
		},
	}
	first, err := s.deployment.Observe(ctx, kubeQuery)
	if err != nil || first.ClusterID != cfg.Deployment.ClusterID || string(first.NamespaceUID) != cfg.Deployment.NamespaceUID ||
		string(first.DeploymentUID) != cfg.Deployment.UID || len(first.Pods) != int(request.Replicas) {
		return Observation{}, ErrUnavailable
	}
	slot := effectreadback.WorkloadSnapshotSlot{ClusterID: first.ClusterID, NamespaceUID: string(first.NamespaceUID),
		DeploymentUID: string(first.DeploymentUID), Epoch: edit.Epoch, Plan: *plan, Pods: make([]effectreadback.SlotPodIdentity, len(first.Pods))}
	ids := make([]string, len(first.Pods))
	for i, pod := range first.Pods {
		ids[i] = string(pod.UID)
		slot.Pods[i] = effectreadback.SlotPodIdentity{UID: ids[i], ResourceVersion: string(pod.ResourceVersion), ContainerID: pod.Container.ContainerID}
	}
	slices.Sort(ids)
	// Choose a whole millisecond strictly after the first physical read. A
	// point preceding that read cannot be made current by a fresh publication.
	at := time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	if !wait(ctx, time.Until(at)) {
		return Observation{}, ErrUnavailable
	}
	query := effectreadback.WorkloadSnapshotQuery{WorkloadSelection: effectreadback.WorkloadSelection{
		InstallationID: cfg.Route.InstallationID, Scope: scope, TargetID: cfg.EvidenceTargetID,
		ComponentID: cfg.ComponentID, InstanceIDs: ids,
	}, ObservedAt: at}
	source, err := s.readRuntime(ctx, query)
	if err != nil {
		return Observation{}, err
	}
	last, err := s.deployment.Observe(ctx, kubeQuery)
	if err != nil || !reflect.DeepEqual(first, last) {
		return Observation{}, ErrUnavailable
	}
	confirmed, err := s.applied.ReadAppliedSlot(ctx, cfg.Route, request.Fence, cfg.Workload.TargetID)
	if err != nil || confirmed != edit || ctx.Err() != nil {
		return Observation{}, ErrUnavailable
	}
	slot.ConfirmedAt = time.Now().UTC()
	snapshot, err := effectreadback.BindWorkloadSnapshotSlot(*source, query, slot)
	if err != nil || !time.Now().Before(at.Add(routeledger.PoolObservationLifetime)) {
		return Observation{}, ErrUnavailable
	}
	if err := s.publisher.PublishWorkloadSnapshot(ctx, snapshot); err != nil || ctx.Err() != nil {
		return Observation{}, ErrUnavailable
	}
	return Observation{Selection: routeledger.PoolSelection{ObservedAt: at, InstanceIDs: slices.Clone(ids)}, SnapshotID: snapshot.SnapshotID}, nil
}

func (s *Sampler) readRuntime(ctx context.Context, query effectreadback.WorkloadSnapshotQuery) (*effectreadback.WorkloadSnapshot, error) {
	for ctx.Err() == nil {
		snapshot, err := s.runtime.ReadWorkloadSnapshot(ctx, query)
		if err != nil && !errors.Is(err, effectreadback.ErrWorkloadSnapshotPending) {
			break
		}
		if snapshot != nil {
			return snapshot, nil
		}
		if !wait(ctx, runtimePollInterval) {
			break
		}
	}
	return nil, ErrUnavailable
}

func wait(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}
