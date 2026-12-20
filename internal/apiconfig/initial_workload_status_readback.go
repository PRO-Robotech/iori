// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

const installationProxyFenceOrigin = "https://iori-workload-fence-readback.prt-iori.svc.cluster.local"

type initialWorkloadStatusReadbackConfig struct {
	ClusterID string    `json:"clusterId"`
	Owner     ReadOwner `json:"owner"`
}

type installationStatusPlacement struct {
	homeAccount string
	target      store.FenceTarget
}

func (p installationStatusPlacement) applies(scope statusevidence.Scope, initial bool) bool {
	return initial && scope.Address.AccountID != p.homeAccount
}

func (p installationStatusPlacement) matches(scope statusevidence.Scope, targets []store.FenceTarget) bool {
	_, digest, ok := store.CanonicalFenceTargets(targets)
	return scope.AssignmentGeneration == 1 && scope.SpecRevision > 0 &&
		jwsv1.ValidID(scope.Address.AccountID) && jwsv1.ValidID(scope.Address.ProjectID) &&
		jwsv1.ValidApplicationID(scope.Address.ApplicationID) && jwsv1.ValidEnvironmentID(scope.Address.EnvironmentID) &&
		ok && digest == scope.ProtectedTargetsDigest && len(targets) == 1 && targets[0] == p.target
}

func (p installationStatusPlacement) ResolveReadTargets(ctx context.Context, request statusevidence.ReadRequest) ([]effectreadback.TargetSelection, error) {
	if ctx.Err() != nil || !p.applies(request.Scope, request.InitialWorkloadPlacement) ||
		!p.matches(request.Scope, request.ProtectedTargets) || len(request.Items) != 1 {
		return nil, errUnavailableDeploymentObservation
	}
	item := request.Items[0]
	if item.Kind != statusevidence.KindInstances || !jwsv1.ValidID(item.ComponentID) || len(item.InstanceIDs) == 0 {
		return nil, errUnavailableDeploymentObservation
	}
	return []effectreadback.TargetSelection{{ItemID: item.ID, Target: p.target}}, nil
}

type installationWorkloadStatusEvidence struct {
	placement                         installationStatusPlacement
	installation, cluster, controller string
	profileID, profileDigest          string
	readback, fallback                statusevidence.Authority
	fence                             effectreadback.WorkloadFenceReader
	suspension                        *effectreadback.WorkloadSnapshotClient
}

func (c Config) loadInitialWorkloadStatusReadback(base statusevidence.Authority,
	projection *apiruntime.VaultProjectionAuthorityConfig,
) (statusevidence.Authority, error) {
	profile := c.Platform.Evidence.InitialWorkloadReadback
	if profile == nil {
		return base, nil
	}
	placement := c.Platform.Placement.InitialWorkload
	if base == nil || placement == nil || projection == nil || projection.NativeWorkloads == nil ||
		c.Runtime.WorkloadEnrollment == nil || !jwsv1.ValidID(profile.ClusterID) || profile.ClusterID != c.Runtime.WorkloadEnrollment.ClusterID {
		return nil, errors.New("initial workload status readback requires the installed native workload cluster and placement")
	}
	native := projection.NativeWorkloads
	installation := native.Installation
	if native.Fence == nil || c.VaultProjectionAuthority == nil || c.VaultProjectionAuthority.NativeWorkloads == nil ||
		installation.TargetID != placement.WorkloadTargetID || installation.ControllerHomeAccountID != placement.AccountID ||
		installation.ControllerSubjectID != placement.ControllerID || !jwsv1.ValidID(native.ProfileID) ||
		!deploymentReadbackDigest.MatchString(native.ProfileDigest) {
		return nil, errors.New("initial workload status readback requires the same enrolled controller, workload target and native profile as its fence")
	}
	budget := c.Platform.Evidence.Timeout.Value()
	if budget == 0 {
		budget = 2 * time.Second
	}
	readback, readbackPin, err := loadControllerEndpoint(profile.Owner, budget)
	if err != nil {
		return nil, err
	}
	fence, fencePin, err := loadControllerEndpoint(c.VaultProjectionAuthority.NativeWorkloads.Fence, budget)
	if err != nil {
		return nil, err
	}
	sharedProxy := readbackPin.Origin == installationProxyReadbackOrigin && fencePin.Origin == installationProxyFenceOrigin &&
		readbackPin.PeerURI == installationProxyServerURI && fencePin.PeerURI == installationProxyServerURI &&
		readbackPin.ClientURI == installationAPIProxyURI && fencePin.ClientURI == installationAPIProxyURI &&
		bytes.Equal(readback.ClientCertificate.Leaf.Raw, fence.ClientCertificate.Leaf.Raw) && readback.RootCAs.Equal(fence.RootCAs)
	if !sharedProxy && (!claimControllerEndpoint(readbackPin, map[string]bool{fencePin.Origin: true}, map[string]bool{fencePin.PeerURI: true, fencePin.ClientURI: true}) ||
		reusesKanameIdentity([]tls.Certificate{fence.ClientCertificate}, readback.ClientCertificate.Leaf, readbackPin.ClientURI)) {
		return nil, errors.New("initial workload status and live fence require separate pinned endpoints and TLS identities")
	}
	target := store.FenceTarget{Kind: "workloads", TargetID: placement.WorkloadTargetID}
	resolver := installationStatusPlacement{homeAccount: placement.AccountID, target: target}
	const ownerID = "initial-workload-status"
	reader, err := effectreadback.New(effectreadback.Config{
		InstallationID: c.InstallationID, Timeout: budget, ParallelOwners: c.Platform.Evidence.ParallelOwners,
		Owners: []effectreadback.OwnerConfig{{ID: ownerID, Origin: readback.Origin, PeerURI: readback.PeerURI,
			ClientCertificate: readback.ClientCertificate, RootCAs: readback.RootCAs}},
		Targets: []effectreadback.TargetBinding{{Target: target, OwnerID: ownerID}},
	}, resolver)
	if err != nil {
		return nil, err
	}
	suspension, err := effectreadback.NewWorkloadSnapshotClient(c.InstallationID, target.TargetID, readback)
	if err != nil {
		return nil, err
	}
	return &installationWorkloadStatusEvidence{
		placement: resolver, installation: c.InstallationID, cluster: profile.ClusterID, controller: placement.ControllerID,
		profileID: native.ProfileID, profileDigest: native.ProfileDigest, readback: reader, fallback: base, fence: native.Fence, suspension: suspension,
	}, nil
}

func (e *installationWorkloadStatusEvidence) VerifyCurrentSuspension(ctx context.Context, query statusevidence.CurrentSuspension) error {
	if ctx.Err() != nil || e.suspension == nil || !e.placement.applies(query.Scope, query.InitialWorkloadPlacement) ||
		!e.placement.matches(query.Scope, query.ProtectedTargets) || query.ControllerSubjectID != e.controller || !jwsv1.ValidID(query.ComponentID) {
		return errUnavailableDeploymentObservation
	}
	measured, err := e.suspension.ReadWorkloadSuspension(ctx, effectreadback.WorkloadSuspensionQuery{
		InstallationID: e.installation, Scope: query.Scope, Target: e.placement.target, ComponentID: query.ComponentID,
	})
	if errors.Is(err, effectreadback.ErrWorkloadSnapshotPending) {
		return statusevidence.ErrCurrentWorkloadMismatch
	}
	if err != nil || ctx.Err() != nil {
		return errUnavailableDeploymentObservation
	}
	if measured.Before(query.ObservedAt.Add(-statusevidence.MaxFutureSkew)) ||
		!measured.Before(query.ObservedAt.Add(statusevidence.SuspensionObservationWindow)) {
		return statusevidence.ErrCurrentWorkloadMismatch
	}
	return nil
}

func (e *installationWorkloadStatusEvidence) ReadStatusEvidence(ctx context.Context, request statusevidence.ReadRequest) (statusevidence.ReadResult, error) {
	if !e.placement.applies(request.Scope, request.InitialWorkloadPlacement) {
		return e.fallback.ReadStatusEvidence(ctx, request)
	}
	if _, err := e.placement.ResolveReadTargets(ctx, request); err != nil {
		return statusevidence.ReadResult{}, err
	}
	result, err := e.readback.ReadStatusEvidence(ctx, request)
	if err != nil || ctx.Err() != nil || result.Scope != request.Scope || len(result.Items) != 1 {
		return statusevidence.ReadResult{}, errUnavailableDeploymentObservation
	}
	item, point := request.Items[0], result.Items[0]
	if point.ID != item.ID || point.Kind != item.Kind || point.Target != e.placement.target {
		return statusevidence.ReadResult{}, errUnavailableDeploymentObservation
	}
	if point.Result == statusevidence.Confirmed && (len(point.Instances) != len(item.InstanceIDs) ||
		!e.matchesPoint(request.Scope, point, item.ObservedAt, request.Historical)) {
		return statusevidence.ReadResult{}, errUnavailableDeploymentObservation
	}
	return result, nil
}

func (e *installationWorkloadStatusEvidence) VerifyCurrentWorkload(ctx context.Context, query statusevidence.CurrentWorkload) error {
	if !e.placement.applies(query.Scope, query.InitialWorkloadPlacement) {
		if verifier, ok := e.fallback.(statusevidence.CurrentWorkloadVerifier); ok {
			return verifier.VerifyCurrentWorkload(ctx, query)
		}
		return nil
	}
	if ctx.Err() != nil || !e.placement.matches(query.Scope, query.ProtectedTargets) ||
		query.ControllerSubjectID != e.controller || query.RouteID != "" || query.RouteVersion != "" ||
		query.RouteTarget != (store.FenceTarget{}) || !jwsv1.ValidID(query.ComponentID) || query.Replicas < 1 ||
		len(query.Point.Instances) != int(query.Replicas) || !e.matchesPoint(query.Scope, query.Point, query.ObservedAt, false) {
		return errUnavailableDeploymentObservation
	}
	fence, err := e.fence.ReadWorkloadFence(ctx, effectreadback.WorkloadFenceQuery{
		InstallationID: e.installation, Scope: query.Scope, Target: e.placement.target,
	})
	identity := fence.WorkloadIdentity
	if err != nil || ctx.Err() != nil || !identity.Valid() {
		return errUnavailableDeploymentObservation
	}
	first := query.Point.Instances[0]
	if identity.ClusterID != e.cluster || identity.NamespaceUID != first.Backend.NamespaceUID || identity.DeploymentUID != first.WorkloadUID {
		return statusevidence.ErrCurrentWorkloadMismatch
	}
	return nil
}

func (e *installationWorkloadStatusEvidence) matchesPoint(scope statusevidence.Scope, point statusevidence.ReadEvidence,
	at time.Time, historical bool,
) bool {
	if point.Kind != statusevidence.KindInstances || point.Target != e.placement.target || point.Result != statusevidence.Confirmed ||
		point.SlotEpoch != 0 || point.Route != nil || point.Job != nil || point.WorkloadRetirement != nil ||
		at.IsZero() || !point.ValidFrom.Equal(at) || !point.ValidThrough.Equal(at) || len(point.Instances) == 0 {
		return false
	}
	first := point.Instances[0]
	if !jwsv1.ValidID(first.WorkloadUID) || !jwsv1.ValidID(first.Backend.NamespaceUID) {
		return false
	}
	for _, instance := range point.Instances {
		if !instance.Ready || !instance.RuntimeImageVerified || instance.InstanceID != instance.Backend.PodUID ||
			instance.Backend.ClusterID != e.cluster || instance.Backend.NamespaceUID != first.Backend.NamespaceUID ||
			instance.WorkloadUID != first.WorkloadUID || instance.Generation != scope.AssignmentGeneration || instance.Revision != scope.SpecRevision ||
			(!historical && (instance.ProfileID != e.profileID || instance.ProfileDigest != e.profileDigest)) {
			return false
		}
	}
	return true
}
