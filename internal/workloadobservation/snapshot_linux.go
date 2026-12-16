// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadobservation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// LaunchAuthority authorizes observation against the active revision and its
// sealed workload profile. The callback treats the target and plan as immutable
// and collects private evidence for use after both owners confirm the approval.
type LaunchAuthority interface {
	ObserveActiveLaunch(ctx context.Context, key workloadfence.Key, componentID, profileHint string,
		observe func(context.Context, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) error) error
}

// PodCreateAudit reads a Metadata CREATE event from the trusted audit source
// for the exact Pod UID. The controller's own Pod report is not this source.
type PodCreateAudit interface {
	ReadPodCreateAudit(context.Context, kubeobserve.UID) ([]byte, error)
}

// NodeLaunch contains the installed node reader and executable pins indexed
// by the direct platform manifest reference. The launcher hash is pinned to
// this installation's carrier.
type NodeLaunch struct {
	Reader         *kubeobserve.RuntimeManifestReader
	LauncherSHA256 string
	Applications   map[string]string
}

type SnapshotSampler struct {
	Key                         workloadfence.Key
	ComponentID, EvidenceTarget string
	Renderer                    *deploymentrender.Renderer
	Authority                   LaunchAuthority
	Kubernetes                  *kubeobserve.Reader
	Pods                        *kubeobserve.PodProvenanceReader
	Audit                       PodCreateAudit
	AuditWebhook, PodCreator    string
	Nodes                       map[string]NodeLaunch
	// OrdinaryDeployment selects the route-free Kubernetes trust profile.
	// Install it without the enhanced audit and node-runtime readers.
	OrdinaryDeployment *OrdinaryDeploymentObservation
	// ProvePodCollectionContinuity enables a bounded exact-start Pod WATCH
	// when LIST versions differ. Enable only for one monotonic native API.
	ProvePodCollectionContinuity bool
}

// SnapshotWindow represents the first complete read of the admitted workload
// and every current Ready app attempt. The second read must follow the chosen point.
type SnapshotWindow struct {
	owner                *SnapshotSampler
	kubernetes           *kubeobserve.Reader
	ordinary             *OrdinaryDeploymentObservation
	watchContinuity      bool
	first                snapshotRead
	notBefore, expiresAt time.Time
}

func (w SnapshotWindow) NotBefore() time.Time { return w.notBefore }
func (w SnapshotWindow) ExpiresAt() time.Time { return w.expiresAt }

// Scope identifies the active declaration measured by the first native read.
func (w SnapshotWindow) Scope() statusevidence.Scope { return w.first.selection.Scope }

// InstanceIDs returns the Ready population attested by the first native read.
func (w SnapshotWindow) InstanceIDs() []string { return slices.Clone(w.first.selection.InstanceIDs) }

type snapshotRead struct {
	selection               effectreadback.WorkloadSelection
	clusterID, namespaceUID string
	profileID               string
	resourceVersion         kubeobserve.ResourceVersion
	ordinary                ordinarySnapshotRead
	population              []snapshotPod
	instances               []effectreadback.NativeWorkloadInstance
}

type snapshotPod struct {
	uid             kubeobserve.UID
	resourceVersion kubeobserve.ResourceVersion
	ready           kubeobserve.ReadyCondition
}

func (s *SnapshotSampler) Begin(ctx context.Context) (SnapshotWindow, error) {
	ctx, cancel := context.WithTimeout(ctx, SnapshotWindowLifetime)
	defer cancel()
	first, err := s.read(ctx, "", nil)
	if err != nil {
		return SnapshotWindow{}, err
	}
	if err := ctx.Err(); err != nil {
		return SnapshotWindow{}, err
	}
	now := time.Now().UTC()
	// ReportStatus represents times at millisecond precision.
	notBefore := now.Truncate(time.Millisecond).Add(time.Millisecond)
	expiresAt := now.Add(SnapshotWindowLifetime)
	return SnapshotWindow{owner: s, kubernetes: s.Kubernetes, ordinary: s.OrdinaryDeployment, watchContinuity: s.ProvePodCollectionContinuity,
		first: first, notBefore: notBefore, expiresAt: expiresAt}, nil
}

// Finish rejects points without a complete native observation on both sides.
// The exact snapshot it returns can be retried with the ordinary publisher.
func (s *SnapshotSampler) Finish(ctx context.Context, window SnapshotWindow, at time.Time) (effectreadback.WorkloadSnapshot, error) {
	now := time.Now()
	if s == nil || window.owner != s || window.kubernetes != s.Kubernetes || window.ordinary != s.OrdinaryDeployment ||
		window.watchContinuity != s.ProvePodCollectionContinuity ||
		at.Before(window.notBefore) || at.After(now) ||
		at.Nanosecond()%int(time.Millisecond) != 0 || !now.Before(window.expiresAt) {
		return effectreadback.WorkloadSnapshot{}, ErrLaunchUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, window.expiresAt)
	defer cancel()
	last, err := s.readClosing(ctx, window.first)
	if err != nil || ctx.Err() != nil {
		return effectreadback.WorkloadSnapshot{}, ErrLaunchUnavailable
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return effectreadback.WorkloadSnapshot{}, ErrLaunchUnavailable
	}
	return effectreadback.NewNativeWorkloadSnapshot(effectreadback.NativeWorkloadSnapshotInput{
		WorkloadSelection: last.selection, SnapshotID: id.String(), ClusterID: last.clusterID, NamespaceUID: last.namespaceUID,
		ResourceVersion: string(last.resourceVersion), MeasuredAt: time.Now().UTC(), ValidFrom: at.UTC(), ValidThrough: at.UTC(), Instances: last.instances,
	})
}

func (s *SnapshotSampler) readClosing(ctx context.Context, first snapshotRead) (snapshotRead, error) {
	if s.OrdinaryDeployment != nil {
		return s.readClosingOrdinary(ctx, first)
	}
	if s.Kubernetes == nil {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	evidence, reading := errgroup.WithContext(ctx)
	listed := make(chan kubeobserve.Snapshot, 1)

	// Both branches start after Finish has admitted the chosen point. The
	// installed reader has its own scoped credentials. The LIST result is
	// consumed only after the fresh launch and its selectors are verified.
	evidence.Go(func() error {
		list, err := s.Kubernetes.List(reading)
		if err != nil {
			return ErrLaunchUnavailable
		}
		listed <- list
		if !s.collectionUnchanged(reading, first.resourceVersion, list.ResourceVersion) {
			return ErrLaunchUnavailable
		}
		return nil
	})
	last, readErr := s.read(reading, first.profileID, func(ctx context.Context) (kubeobserve.Snapshot, error) {
		select {
		case list := <-listed:
			return list, nil
		case <-ctx.Done():
			return kubeobserve.Snapshot{}, ctx.Err()
		}
	})
	if readErr != nil {
		cancel()
	}
	if evidence.Wait() != nil || readErr != nil || ctx.Err() != nil || !first.sameWorkload(last) {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	return last, nil
}

func (s *SnapshotSampler) collectionUnchanged(ctx context.Context, from, through kubeobserve.ResourceVersion) bool {
	if from == "" || through == "" {
		return false
	}
	// Matching instances alone cannot rule out a Pod entering and leaving the
	// collection between the two reads. Prove the gap only on a pinned API.
	if !s.ProvePodCollectionContinuity {
		return from == through
	}
	return s.Kubernetes.ProvePodCollectionUnchanged(ctx, from, through) == nil
}

func (a snapshotRead) sameWorkload(b snapshotRead) bool {
	return a.clusterID == b.clusterID && a.namespaceUID == b.namespaceUID && a.profileID == b.profileID &&
		a.ordinary.identity == b.ordinary.identity &&
		slices.Equal(a.population, b.population) && reflect.DeepEqual(a.selection, b.selection) && reflect.DeepEqual(a.instances, b.instances)
}

func (s *SnapshotSampler) read(ctx context.Context, profileHint string, listPods func(context.Context) (kubeobserve.Snapshot, error)) (snapshotRead, error) {
	if s == nil || s.Renderer == nil || s.Authority == nil {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	if ordinary := s.OrdinaryDeployment; ordinary != nil {
		MarkOrdinaryProofStep(ctx, "sampler_config")
		if ordinary.Kubernetes == nil || ordinary.Command == nil || s.Kubernetes != nil || s.Pods != nil || s.Audit != nil || len(s.Nodes) > 0 {
			return snapshotRead{}, ErrLaunchUnavailable
		}
		MarkOrdinaryProofStep(ctx, "active_launch")
	} else if s.Kubernetes == nil || s.Pods == nil || s.Audit == nil {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	var sample snapshotRead
	err := s.Authority.ObserveActiveLaunch(ctx, s.Key, s.ComponentID, profileHint, func(ctx context.Context,
		target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan,
	) error {
		var err error
		if s.OrdinaryDeployment != nil {
			sample, err = s.observeOrdinary(ctx, target, plan)
		} else {
			sample, err = s.observe(ctx, target, plan, listPods)
		}
		return err
	})
	if err != nil || ctx.Err() != nil {
		MarkOrdinaryProofFailure(ctx, err)
		return snapshotRead{}, ErrLaunchUnavailable
	}
	// An ordinary authority can confirm that there is no current approved
	// launch without running the observation. That does not open a window.
	if s.OrdinaryDeployment != nil && len(sample.instances) == 0 {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	return sample, nil
}

func (s *SnapshotSampler) observe(ctx context.Context, target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan,
	listPods func(context.Context) (kubeobserve.Snapshot, error),
) (snapshotRead, error) {
	approved, err := s.Renderer.RenderApprovedLaunch(ctx, s.Key, target, plan)
	if err != nil || plan.ComponentID != s.ComponentID || !hasEvidenceTarget(target, s.EvidenceTarget) ||
		!s.Kubernetes.Matches(s.Key.Address.AccountID, approved.SelectorLabels()) || !s.Pods.SameCollection(s.Kubernetes) {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	component, imageDigest, fingerprint, err := launchComponent(target, s.ComponentID)
	if err != nil {
		return snapshotRead{}, err
	}
	if listPods == nil {
		listPods = s.Kubernetes.List
	}
	list, err := listPods(ctx)
	if err != nil {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	population, ready, err := snapshotReadyPods(list.Pods, component.GetReplicas())
	if err != nil {
		return snapshotRead{}, err
	}
	instances := make([]effectreadback.NativeWorkloadInstance, len(ready))
	ids := make([]string, len(ready))
	repository, manifest, _ := approved.OCI()
	directRef := repository + "@" + manifest
	group, work := errgroup.WithContext(ctx)
	group.SetLimit(4)
	for i, pod := range ready {
		ids[i] = string(pod.UID)
		group.Go(func() error {
			result, err := s.readInstance(work, pod, approved, plan, directRef, imageDigest, fingerprint)
			if err == nil {
				instances[i] = result
			}
			return err
		})
	}
	if group.Wait() != nil || ctx.Err() != nil {
		return snapshotRead{}, ErrLaunchUnavailable
	}
	return snapshotRead{clusterID: plan.ClusterID, namespaceUID: plan.NamespaceUID, profileID: plan.ProfileID, resourceVersion: list.ResourceVersion,
		population: population, instances: instances,
		selection: effectreadback.WorkloadSelection{InstallationID: s.Key.InstallationID, Scope: plan.Scope, TargetID: s.EvidenceTarget,
			ComponentID: s.ComponentID, InstanceIDs: ids}}, nil
}

// Check the complete live population before selecting the Ready attempts
// that can be joined to native runtime evidence.
func snapshotReadyPods(pods []kubeobserve.Pod, replicas int32) ([]snapshotPod, []kubeobserve.Pod, error) {
	live := slices.DeleteFunc(slices.Clone(pods), func(pod kubeobserve.Pod) bool {
		return pod.Phase == kubeobserve.PodSucceeded || pod.Phase == kubeobserve.PodFailed
	})
	if len(live) != int(replicas) {
		return nil, nil, ErrLaunchUnavailable
	}
	slices.SortFunc(live, func(a, b kubeobserve.Pod) int { return strings.Compare(string(a.UID), string(b.UID)) })
	population := make([]snapshotPod, 0, len(live))
	ready := make([]kubeobserve.Pod, 0, len(live))
	for _, pod := range live {
		population = append(population, snapshotPod{uid: pod.UID, resourceVersion: pod.ResourceVersion, ready: pod.Ready})
		switch pod.Ready {
		case kubeobserve.ReadyTrue:
			ready = append(ready, pod)
		case kubeobserve.ReadyFalse:
			// This Pod is part of the observed population without a Ready attempt.
		default:
			return nil, nil, ErrLaunchUnavailable
		}
	}
	if len(ready) == 0 {
		return nil, nil, ErrLaunchUnavailable
	}
	return population, ready, nil
}

func (s *SnapshotSampler) readInstance(ctx context.Context, pod kubeobserve.Pod, approved *deploymentrender.ApprovedLaunch,
	plan *effectreadback.WorkloadPlan, directRef, imageDigest, fingerprint string,
) (effectreadback.NativeWorkloadInstance, error) {
	node := s.Nodes[pod.NodeName]
	appHash := node.Applications[directRef]
	i := slices.IndexFunc(pod.OwnerReferences, func(owner kubeobserve.OwnerReference) bool { return owner.Controller })
	if i == -1 || pod.Phase != kubeobserve.PodRunning || pod.Ready != kubeobserve.ReadyTrue || node.Reader == nil ||
		appHash == "" || node.LauncherSHA256 == "" || pod.ServiceAccountName != s.Key.Address.ApplicationID {
		return effectreadback.NativeWorkloadInstance{}, ErrLaunchUnavailable
	}
	event, err := s.Audit.ReadPodCreateAudit(ctx, pod.UID)
	if err != nil {
		return effectreadback.NativeWorkloadInstance{}, ErrLaunchUnavailable
	}
	query := kubeobserve.PodCreateAuditQuery{WebhookName: s.AuditWebhook, Creator: s.PodCreator,
		PodProvenanceQuery: kubeobserve.PodProvenanceQuery{Name: pod.Name, UID: pod.UID, ResourceVersion: pod.ResourceVersion,
			ServiceAccountName: pod.ServiceAccountName, ServiceAccountUID: kubeobserve.UID(plan.ServiceAccountUID), Owner: pod.OwnerReferences[i]}}
	pins := kubeobserve.ExpectedExecutableDigests{ApplicationSHA256: appHash, LauncherSHA256: node.LauncherSHA256}
	launch, err := observeApprovedLaunch(ctx, approved, s.Pods, node.Reader, s.Key, plan, query, event, pins)
	if err != nil {
		return effectreadback.NativeWorkloadInstance{}, err
	}
	fact := launch.Runtime.Exec
	raw, err := json.Marshal(struct {
		TemplateDigest string
		Exec           kubeobserve.ContainerExec
	}{launch.PodIdentity.TemplateDigest, fact})
	if err != nil {
		return effectreadback.NativeWorkloadInstance{}, ErrLaunchUnavailable
	}
	digest := sha256.Sum256(raw)
	uid := string(pod.UID)
	return effectreadback.NativeWorkloadInstance{
		PodResourceVersion: string(pod.ResourceVersion), NodeUID: fact.Key.Scope.NodeUID,
		ContainerID: "containerd://" + fact.Key.ContainerID, RuntimeStateVersion: "sha256:" + hex.EncodeToString(digest[:]),
		Instance: statusevidence.Instance{InstanceID: uid, ImageDigest: imageDigest, RuntimeImageDigest: launch.Runtime.ManifestDigest,
			AppliedFingerprint: fingerprint, ProfileID: plan.ProfileID, LaunchPlanDigest: plan.LaunchPlanDigest,
			Generation: plan.Scope.AssignmentGeneration, Revision: plan.Scope.SpecRevision, Ready: true, RuntimeImageVerified: true,
			Backend:  statusevidence.Backend{ClusterID: plan.ClusterID, NamespaceUID: plan.NamespaceUID, PodUID: uid},
			Bindings: slices.Clone(plan.Bindings), WorkloadUID: string(launch.PodIdentity.Deployment.UID)},
	}, nil
}

func launchComponent(target *ioriv1.ControllerTarget, id string) (*ioriv1.ComponentSpec, string, string, error) {
	current := target.GetCurrent()
	normalized, err := spec.NormalizeV1(current.GetSpec(), current.GetNormalizationVersion())
	if err != nil || normalized.Digest != current.GetSpecDigest() {
		return nil, "", "", ErrLaunchUnavailable
	}
	for _, component := range normalized.Spec.Components {
		if component.GetComponentId() == id {
			image, err := spec.ParseImage(component.GetImage())
			if err == nil {
				return component, image.Digest, normalized.ComponentFingerprints[id], nil
			}
		}
	}
	return nil, "", "", ErrLaunchUnavailable
}

func hasEvidenceTarget(target *ioriv1.ControllerTarget, id string) bool {
	for _, item := range target.GetProtectedTargets() {
		if item.GetKind() == "workloads" && item.GetTargetId() == id && id != "" {
			return true
		}
	}
	return false
}
