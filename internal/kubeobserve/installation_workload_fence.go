// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const installationWorkloadEnvironmentLabel = "iori.pro-robotech.io/environment-id"

// InstallationWorkloadFenceReader checks the physical slot named by a durable
// fence. The Kubernetes credential needs only GET on the referenced objects.
type InstallationWorkloadFenceReader struct {
	identity *ProfileIdentityReader
}

func NewInstallationWorkloadFenceReader(cfg ProfileIdentityConfig) (*InstallationWorkloadFenceReader, error) {
	identity, err := NewProfileIdentityReader(cfg)
	if err != nil {
		return nil, err
	}
	return &InstallationWorkloadFenceReader{identity: identity}, nil
}

// Read checks the Deployment and its ServiceAccount between two observations
// of the active Namespace lifetime, using one credential and one deadline.
func (r *InstallationWorkloadFenceReader) Read(ctx context.Context, key workloadfence.Key, object workloadfence.Object) (workloadfence.ObjectState, error) {
	return r.read(ctx, key, object, nil)
}

func (r *InstallationWorkloadFenceReader) read(ctx context.Context, key workloadfence.Key, object workloadfence.Object,
	verify func(context.Context, string, ownedDeployment) error,
) (workloadfence.ObjectState, error) {
	if r == nil || r.identity == nil || ctx == nil {
		return workloadfence.ObjectState{}, ErrInvalidConfig
	}
	identity, address := r.identity, key.Address
	if object.ClusterID != identity.clusterID || object.Namespace != address.AccountID || object.Name != address.EnvironmentID ||
		!ids.IsValid(address.AccountID, "acc") || !jwsv1.ValidApplicationID(address.ApplicationID) ||
		!jwsv1.ValidEnvironmentID(address.EnvironmentID) || !jwsv1.ValidID(object.NamespaceUID) || !jwsv1.ValidID(object.UID) ||
		!jwsv1.ValidID(key.InstallationID) || !jwsv1.ValidID(key.OwnerID) || !jwsv1.ValidID(key.TargetID) || !jwsv1.ValidID(address.ProjectID) {
		return workloadfence.ObjectState{}, workloadfence.ErrInvalid
	}

	ctx, cancel := context.WithTimeout(ctx, identity.timeout)
	defer cancel()
	credential, err := readCredential(ctx, identity.credentials)
	if err != nil {
		return workloadfence.ObjectState{}, workloadFenceUnavailable(err)
	}
	namespacePath := "/api/v1/namespaces/" + object.Namespace
	namespace := profileIdentityResource{kind: "Namespace", resource: "namespaces", name: object.Namespace, uid: UID(object.NamespaceUID)}
	if _, err := identity.checkResource(ctx, credential, namespacePath, namespace); err != nil {
		return workloadfence.ObjectState{}, workloadFenceUnavailable(err)
	}

	endpoint := identity.origin
	endpoint.Path = "/apis/apps/v1/namespaces/" + object.Namespace + "/deployments/" + object.Name
	raw, _, err := readKubernetesJSON(ctx, identity.http, endpoint, credential, maxPageBytes)
	if err != nil {
		return workloadfence.ObjectState{}, workloadFenceUnavailable(err)
	}
	labels := map[string]string{installationWorkloadEnvironmentLabel: object.Name}
	slot := WorkloadSlotIdentity{ServiceAccount: address.ApplicationID, SelectorLabels: labels}
	deployment, err := decodeOwnedDeployment(raw, object, labels, &slot)
	if err != nil {
		return workloadfence.ObjectState{}, err
	}
	annotations := deployment.annotations
	serviceAccountUID := annotations[WorkloadSlotServiceAccountUIDAnnotation]
	if !validWorkloadMarker(annotations[WorkloadSlotIntentAnnotation], "sha256:") ||
		annotations[WorkloadSlotNamespaceUIDAnnotation] != object.NamespaceUID || !jwsv1.ValidID(serviceAccountUID) ||
		!slot.matchesTemplate(deployment.template, false) {
		return workloadfence.ObjectState{}, workloadFenceUnavailable(ErrInvalidResponse)
	}

	serviceAccount := profileIdentityResource{kind: "ServiceAccount", resource: "serviceaccounts", name: address.ApplicationID,
		namespace: object.Namespace, uid: UID(serviceAccountUID)}
	if _, err := identity.checkResource(ctx, credential, namespacePath+"/serviceaccounts/"+serviceAccount.name, serviceAccount); err != nil {
		return workloadfence.ObjectState{}, workloadFenceUnavailable(err)
	}
	deployment.state.ServiceAccountUID = serviceAccountUID
	if verify != nil {
		if err := verify(ctx, credential, deployment); err != nil {
			return workloadfence.ObjectState{}, err
		}
	}
	if _, err := identity.checkResource(ctx, credential, namespacePath, namespace); err != nil {
		return workloadfence.ObjectState{}, workloadFenceUnavailable(err)
	}
	return deployment.state, nil
}

func (r *InstallationWorkloadFenceReader) CloseIdleConnections() {
	if r != nil && r.identity != nil {
		r.identity.http.CloseIdleConnections()
	}
}
