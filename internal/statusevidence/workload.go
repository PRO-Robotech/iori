// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package statusevidence

import (
	"context"
	"errors"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func (e *evaluator) evaluateSuspension(ctx context.Context, item work, authority Authority) (*ioriv1.ComponentStatus, error) {
	input := item.input
	status := &ioriv1.ComponentStatus{ComponentId: input.GetComponentId(), Kind: input.GetKind(), State: input.GetState(),
		RequestedReplicas: proto.Int32(0), MatchingReadyReplicas: proto.Int32(0), ExpectedImageDigest: item.spec.imageDigest}
	if input.GetState() != "suspended" {
		return status, nil
	}
	if !e.query.InitialWorkloadPlacement || e.request.Historical || !e.query.Now.Before(e.observedAt.Add(SuspensionObservationWindow)) {
		return nil, invalid(item.field+"/state", "confirm suspension with a fresh report for the current declaration")
	}
	verifier, ok := authority.(CurrentSuspensionVerifier)
	if !ok {
		return nil, apierror.Dependency()
	}
	err := verifier.VerifyCurrentSuspension(ctx, CurrentSuspension{
		Scope: e.request.Scope, ProtectedTargets: e.request.ProtectedTargets, ControllerSubjectID: e.query.ControllerSubjectID,
		ComponentID: input.GetComponentId(), ObservedAt: e.observedAt, InitialWorkloadPlacement: e.query.InitialWorkloadPlacement,
	})
	if errors.Is(err, ErrCurrentWorkloadMismatch) {
		return nil, invalid(item.field+"/state", "the live Kubernetes workload has not confirmed suspension")
	}
	if err != nil || ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	return status, nil
}

func (e *evaluator) evaluateWorkload(ctx context.Context, item work, result *Result) (*ioriv1.ComponentStatus, bool, bool, error) {
	input := item.input
	id := input.GetComponentId()
	replicas := item.spec.spec.GetReplicas()
	status := &ioriv1.ComponentStatus{
		ComponentId: id, Kind: input.GetKind(), State: input.GetState(),
		RequestedReplicas: proto.Int32(replicas), ExpectedImageDigest: item.spec.imageDigest,
	}

	instances, matching, err := e.workloadInstances(ctx, item, status)
	if err != nil {
		return nil, false, false, err
	}
	status.MatchingReadyReplicas = proto.Int32(matching)
	claimedReady := input.GetState() == "ready"
	workloadReady := matching >= replicas && covers(e.rows[item.instances], e.observedAt)
	if claimedReady && !workloadReady {
		result.addDiagnostic(id, "INSUFFICIENT_READY_INSTANCES", "verify_instances", "kubernetes", "wait_for_reconciliation")
	}

	routeReady := true
	if item.spec.spec.GetRoute() != nil {
		routeReady, err = e.evaluateRoute(ctx, item, status, instances, result)
		if err != nil {
			return nil, false, false, err
		}
	}
	ready := claimedReady && workloadReady && routeReady
	if claimedReady && !ready {
		status.State = "pending"
	}
	if !ready {
		status.VerifiedEndpoint = nil
	}
	sortImages(status)
	return status, ready, input.GetState() == "failed", nil
}

func (e *evaluator) workloadInstances(ctx context.Context, item work, status *ioriv1.ComponentStatus) (map[string]Instance, int32, error) {
	row := e.rows[item.instances]
	input := item.input.GetReadyInstances()
	if len(row.Instances) != len(input) || row.Route != nil || row.Job != nil {
		return nil, 0, invalid(item.field+"/readyInstances", "ready instance set must match the effect owner's evidence")
	}
	instances := make(map[string]Instance, len(row.Instances))
	backends := make(map[Backend]bool, len(row.Instances))
	for _, instance := range row.Instances {
		if _, repeated := instances[instance.InstanceID]; repeated || backends[instance.Backend] {
			return nil, 0, apierror.Dependency()
		}
		instances[instance.InstanceID] = instance
		backends[instance.Backend] = true
	}
	var matching int32
	field := item.field + "/readyInstances"
	for _, claim := range input {
		instance, found := instances[claim.GetInstanceId()]
		if !found || !instance.Ready || !matchesInstance(claim, instance) {
			return nil, 0, invalid(field, "ready instance must match the effect owner's evidence")
		}
		if err := e.verifyInstance(ctx, item.input.GetComponentId(), field, instance, true); err != nil {
			return nil, 0, err
		}
		if instance.Revision == e.report.GetSpecRevision() && instance.Generation == e.report.GetAssignmentGeneration() {
			matching++
		}
		addImage(status, instance.ImageDigest, instance.RuntimeImageDigest)
	}
	return instances, matching, nil
}

func matchesInstance(claim *ioriv1.InstanceEvidence, instance Instance) bool {
	return claim.GetInstanceId() == instance.InstanceID && claim.GetRevision() == instance.Revision &&
		claim.GetImageDigest() == instance.ImageDigest && claim.GetRuntimeImageDigest() == instance.RuntimeImageDigest &&
		claim.GetAppliedFingerprint() == instance.AppliedFingerprint
}

// usageCohort runs after a successful independent check of the live workload.
// Only a complete current-generation population can represent a component.
func (e *evaluator) usageCohort(item work) (contract.Cohort, bool) {
	instances := e.rows[item.instances].Instances
	cohort := contract.Cohort{ComponentID: item.input.GetComponentId()}
	if len(instances) != int(item.spec.spec.GetReplicas()) {
		return contract.Cohort{}, false
	}
	for _, instance := range instances {
		backend := instance.Backend
		if instance.Generation != e.request.Scope.AssignmentGeneration || instance.Revision != e.request.Scope.SpecRevision ||
			!jwsv1.ValidID(backend.ClusterID) || !contract.ValidPodUID(backend.PodUID) ||
			(cohort.ClusterID != "" && cohort.ClusterID != backend.ClusterID) {
			return contract.Cohort{}, false
		}
		cohort.ClusterID = backend.ClusterID
		cohort.PodUIDs = append(cohort.PodUIDs, backend.PodUID)
	}
	slices.Sort(cohort.PodUIDs)
	return cohort, cohort.Valid()
}

func (e *evaluator) verifyInstance(ctx context.Context, componentID, field string, instance Instance, verifyBindings bool) error {
	if !validBackend(instance.Backend) || instance.InstanceID != instance.Backend.PodUID ||
		instance.Generation <= 0 || instance.Generation > e.report.GetAssignmentGeneration() || instance.Revision <= 0 ||
		!ValidRuntimeImage(instance.ImageDigest, instance.RuntimeImageDigest, instance.RuntimeImageVerified) {
		return invalid(field, "instance identity, generation, revision or image provenance cannot be verified")
	}
	config, err := e.loadConfig(ctx, instance.Revision, field)
	if err != nil {
		return err
	}
	component, found := config[componentID]
	if !found || instance.ImageDigest != component.imageDigest || instance.AppliedFingerprint != component.fingerprint {
		return invalid(field, "instance image and applied fingerprint must match its saved declaration")
	}
	if verifyBindings && !MatchesBindings(component.spec.GetBindings(), instance.Bindings) {
		return invalid(field, "effect owner did not confirm the declared binding versions")
	}
	return nil
}

func validBackend(backend Backend) bool {
	return backend.ClusterID != "" && backend.NamespaceUID != "" && backend.PodUID != ""
}

// ValidRuntimeImage checks an exact image digest or verified manifest membership.
func ValidRuntimeImage(expected, actual string, membershipVerified bool) bool {
	return digest.MatchString(expected) && digest.MatchString(actual) && (expected == actual || membershipVerified)
}

// MatchesBindings compares the exact declared binding versions and environment slots.
func MatchesBindings(expected []*ioriv1.EnvBinding, actual []Binding) bool {
	if len(expected) != len(actual) {
		return false
	}
	for _, binding := range expected {
		want := Binding{binding.GetKind(), binding.GetRef().GetId(), binding.GetRef().GetVersion(), binding.GetEnvName()}
		if !slices.Contains(actual, want) {
			return false
		}
	}
	return true
}

func addImage(status *ioriv1.ComponentStatus, expected, actual string) {
	if !slices.ContainsFunc(status.ObservedImages, func(image *ioriv1.ObservedImage) bool {
		return expected == image.GetImageDigest() && actual == image.GetRuntimeImageDigest()
	}) {
		status.ObservedImages = append(status.ObservedImages, &ioriv1.ObservedImage{ImageDigest: expected, RuntimeImageDigest: actual})
	}
}

func sortImages(status *ioriv1.ComponentStatus) {
	slices.SortFunc(status.ObservedImages, func(a, b *ioriv1.ObservedImage) int {
		if order := strings.Compare(a.GetImageDigest(), b.GetImageDigest()); order != 0 {
			return order
		}
		return strings.Compare(a.GetRuntimeImageDigest(), b.GetRuntimeImageDigest())
	})
}
