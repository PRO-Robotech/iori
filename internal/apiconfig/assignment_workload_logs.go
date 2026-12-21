// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

func (w *loadedAssignmentInstallationWorkload) workloadLogReconciler(scope ownercontrol.Scope, component string, identity kubeobserve.ProfileIdentityQuery,
) func(context.Context, workloadfence.Pair, func(context.Context) error) error {
	if w.config.NativeAdmission == nil || w.config.NativeAdmission.ManagedHTTPS == nil ||
		w.config.NativeAdmission.ManagedHTTPS.ObservationRegistry == nil {
		return nil
	}
	return func(ctx context.Context, pair workloadfence.Pair, confirm func(context.Context) error) error {
		runtime, approval := w.managedHTTPS(), w.deploymentApproval()
		if runtime == nil || runtime.registry == nil || approval == nil || confirm == nil {
			return workloadfence.ErrUnavailable
		}
		return w.publishWorkloadLogPods(ctx, runtime.registry, approval, scope, component, identity, pair, confirm)
	}
}

func (w *loadedAssignmentInstallationWorkload) publishWorkloadLogPods(ctx context.Context, registry observationregistry.Store,
	approval *assignmentDeploymentApproval, scope ownercontrol.Scope, component string, identity kubeobserve.ProfileIdentityQuery,
	pair workloadfence.Pair, confirm func(context.Context) error,
) error {
	address := scope.Address
	if scope.InstallationID != approval.key.InstallationID || scope.ControllerID != approval.controller || scope.Target != approval.target ||
		component != approval.component || identity.ClusterID != approval.cluster || identity.AccountID != address.AccountID ||
		identity.ApplicationID != address.ApplicationID || address.AccountID == approval.home ||
		pair.Generation < 1 || pair.Revision < 1 {
		return workloadfence.ErrDenied
	}
	if err := confirm(ctx); err != nil {
		return err
	}
	key := approval.workloadLogWitnessKey()
	if key == nil {
		return workloadfence.ErrUnavailable
	}
	reader, err := w.workloadLogReader(store.Address(address))
	if err != nil {
		return err
	}
	defer reader.CloseIdleConnections()
	current, err := reader.List(ctx)
	if err != nil {
		return err
	}
	var bindings []observationregistry.WorkloadBinding
	checked := make(map[launchadmission.DirectDeploymentApprovalQuery]directDeploymentSelection)
	for _, pod := range current.Pods {
		if pod.DeletionTimestamp != nil || pod.ServiceAccountName != address.ApplicationID {
			continue
		}
		record, err := approval.plans.storage.FindDeploymentPodAdmission(ctx, scope.InstallationID, identity.ClusterID, string(pod.UID))
		if err != nil || record == nil {
			continue
		}
		witness, err := launchadmission.VerifyDeploymentPodWitness(record.Data, key)
		if err != nil || !matchesWorkloadLogWitness(*record, witness, scope, component, identity, pair, pod) {
			continue
		}
		// Confirm the approved plan, native parent UIDs, and open fence once
		// per ReplicaSet, independently of the Pod's readiness or phase.
		candidate := witness.Candidate
		selected, found := checked[candidate.Query]
		if !found {
			var stage string
			memo := new(deploymentPodApprovalMemo)
			plan, err := approval.resolve(context.WithValue(ctx, deploymentPodApprovalKey{}, memo), candidate.Query, &stage)
			if err == nil && plan != nil {
				selected = memo.selected
			}
			checked[candidate.Query] = selected
		}
		if selected.plan != record.Selection || selected.native.Object.UID != witness.DeploymentUID ||
			selected.native.Object.NamespaceUID != witness.NamespaceUID || selected.native.ServiceAccountUID != witness.ServiceAccountUID ||
			selected.enrollment.serviceAccountID != witness.KanameServiceAccountID || selected.enrollment.clientID != witness.KanameClientID {
			continue
		}
		created, err := reader.ReadWorkloadLogPod(ctx, kubeobserve.PodProvenanceQuery{
			Name: candidate.PodName, UID: pod.UID, ServiceAccountName: address.ApplicationID, ServiceAccountUID: identity.ServiceAccountUID,
			Owner: kubeobserve.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: candidate.Query.ReplicaSetName,
				UID: kubeobserve.UID(candidate.Query.ReplicaSetUID), Controller: true},
			FinalCreateDigest: candidate.ShapeDigest,
		})
		if err != nil {
			continue
		}
		bindings = append(bindings, observationregistry.WorkloadBinding{
			InstallationID: scope.InstallationID, ClusterID: identity.ClusterID, Address: kubeobserve.RouteReferenceAddress(address),
			Pair: pair, NamespaceUID: string(identity.NamespaceUID), DeploymentUID: witness.DeploymentUID,
			PodName: pod.Name, PodUID: string(pod.UID), CreatedAt: created.UnixMilli(), ObservedAt: time.Now().UnixMilli(),
		})
	}
	if len(bindings) == 0 {
		return ctx.Err()
	}
	return observationregistry.PublishWorkloads(ctx, registry, bindings, confirm)
}

func (r *assignmentDeploymentApproval) workloadLogWitnessKey() ed25519.PublicKey {
	var found ed25519.PublicKey
	scope := FenceScope{Kind: r.target.Kind, TargetID: r.target.TargetID, Mechanism: "fenced_at_owner"}
	for _, key := range r.effect.Proofs.Keys {
		if key.Issuer != r.effect.Signer.Issuer || key.KeyID != r.effect.Signer.KeyID || !slices.Contains(key.Scopes, scope) {
			continue
		}
		public, err := decodeProofKey(key.PublicKey)
		if err != nil || found != nil {
			return nil
		}
		found = public
	}
	return found
}

func matchesWorkloadLogWitness(record workloadplans.DeploymentPodAdmission, witness launchadmission.DeploymentPodWitness,
	scope ownercontrol.Scope, component string, identity kubeobserve.ProfileIdentityQuery, pair workloadfence.Pair, pod kubeobserve.Pod,
) bool {
	selected, candidate := record.Selection, witness.Candidate
	query := candidate.Query
	return selected.InstallationID == scope.InstallationID && selected.Scope.Address == store.Address(scope.Address) &&
		selected.Target == scope.Target && selected.ComponentID == component && selected.ProfileID == query.ProfileID &&
		selected.Scope.AssignmentGeneration == pair.Generation && selected.Scope.SpecRevision == pair.Revision &&
		selected.Scope.ProtectedTargetsDigest == pair.TargetsDigest && record.ClusterID == identity.ClusterID && record.PodUID == string(pod.UID) &&
		witness.InstallationID == scope.InstallationID && witness.ClusterID == identity.ClusterID && witness.TargetID == scope.Target.TargetID &&
		witness.ProjectID == scope.Address.ProjectID && witness.ComponentID == component && witness.ProtectedTargetsDigest == pair.TargetsDigest &&
		witness.NamespaceUID == string(identity.NamespaceUID) && witness.ServiceAccountUID == string(identity.ServiceAccountUID) &&
		candidate.PodUID == string(pod.UID) && candidate.PodName == pod.Name && query.Namespace == identity.AccountID &&
		query.ServiceAccount == identity.ApplicationID && query.EnvironmentID == scope.Address.EnvironmentID &&
		query.AssignmentGeneration == strconv.FormatInt(pair.Generation, 10) && query.Revision == strconv.FormatInt(pair.Revision, 10)
}

func (w *loadedAssignmentInstallationWorkload) workloadLogReader(address store.Address) (*kubeobserve.Reader, error) {
	return kubeobserve.New(kubeobserve.Config{
		Origin: w.identity.Origin, RootCAs: w.identity.RootCAs, Timeout: w.identity.Timeout, Credentials: w.identity.Credentials,
		Namespace: address.AccountID, MatchLabels: map[string]string{assignmentWorkloadEnvironmentLabel: address.EnvironmentID},
	})
}
