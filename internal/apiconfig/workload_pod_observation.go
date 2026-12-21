// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// An authenticated CREATE record supplies the Pod and parent UIDs and final
// shape. The API accepts no token, Pod body, URL or Kubernetes path. The
// controller checks the same live object before delivery, including Pending.
type workloadPodRequest struct {
	Address                                     store.Address
	Target, NamespaceUID, ServiceAccountUID     string
	Name, UID, OwnerName, OwnerUID, ShapeDigest string
	DeploymentUID                               string `json:",omitempty"`
	ApplicationImage                            string `json:",omitempty"`
	Approval                                    deploymentrender.PodObservationApproval
}

func (r workloadPodRequest) valid(s workloadFactScope) bool {
	if !workloadfence.AllowsInstallationAddress(s.SystemAccount, r.Address) || !r.query().ValidCreateWitness() {
		return false
	}
	uids := []string{r.UID, r.OwnerUID, r.ServiceAccountUID, r.NamespaceUID}
	switch {
	case r.Target == s.Target:
		if !r.Approval.ValidFor(r.Address.AccountID, r.Address.ApplicationID, r.ApplicationImage) {
			return false
		}
		uids = append(uids, r.DeploymentUID)
	case s.JobTarget != "" && r.Target == s.JobTarget:
		if r.DeploymentUID != "" || r.ApplicationImage != "" || !r.Approval.ValidForJob(r.Address.AccountID, r.Address.ApplicationID, r.OwnerName) {
			return false
		}
	default:
		return false
	}
	for i, id := range uids {
		if !jwsv1.ValidJTI(id) || slices.Contains(uids[:i], id) {
			return false
		}
	}
	return true
}

func (r workloadPodRequest) query() kubeobserve.PodProvenanceQuery {
	owner := kubeobserve.OwnerReference{Name: r.OwnerName, UID: kubeobserve.UID(r.OwnerUID), Controller: true}
	if r.DeploymentUID != "" {
		owner.APIVersion, owner.Kind = "apps/v1", "ReplicaSet"
	} else {
		owner.APIVersion, owner.Kind = "batch/v1", "Job"
	}
	return kubeobserve.PodProvenanceQuery{Name: r.Name, UID: kubeobserve.UID(r.UID), Owner: owner, FinalCreateDigest: r.ShapeDigest,
		ServiceAccountName: r.Address.ApplicationID, ServiceAccountUID: kubeobserve.UID(r.ServiceAccountUID)}
}

func (c *workloadFactReconciler) confirmPod(ctx context.Context, r workloadPodRequest) (bool, error) {
	if c.identity == nil {
		return false, workloadfence.ErrUnavailable
	}
	query := r.query()
	if r.Target == c.scope.Target {
		key, object := (workloadFactRequest{Scope: c.scope, Deployment: &workloadFactDeployment{
			Address: r.Address, NamespaceUID: r.NamespaceUID, DeploymentUID: r.DeploymentUID,
		}}).objects()
		return c.identity.VerifyInstalledDeploymentPod(ctx, key, object, query, r.Approval.VerifyPod)
	}
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: c.scope.Cluster, AccountID: r.Address.AccountID, ApplicationID: r.Address.ApplicationID,
		NamespaceUID: kubeobserve.UID(r.NamespaceUID), ServiceAccountUID: query.ServiceAccountUID}
	return c.identity.VerifyInstalledJobPod(ctx, identity, r.Address.EnvironmentID, query, r.Approval.VerifyPod)
}

// Reconstructing the exact query here also rejects dropped or substituted
// fields such as a different parent type or an unexpected resource version.
func (c *workloadObservationClient) persistedPod(ctx context.Context, request workloadPodRequest, q kubeobserve.PodProvenanceQuery) (bool, error) {
	request.Name, request.UID = q.Name, string(q.UID)
	request.OwnerName, request.OwnerUID = q.Owner.Name, string(q.Owner.UID)
	request.ShapeDigest = q.FinalCreateDigest
	if request.query() != q {
		return false, workloadfence.ErrDenied
	}
	p, err := c.exchange(ctx, workloadFactRequest{Pod: &request})
	if err != nil {
		return false, err
	}
	return *p.Persisted, nil
}
