// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// CheckDeliveryMaterialSlot proves the prepared Deployment and its namespace
// and ServiceAccount lifetimes through the pinned Kubernetes API.
func (r *ProfileIdentityReader) CheckDeliveryMaterialSlot(ctx context.Context, p PreparedDeliveryMaterialCreate, selector map[string]string) error {
	if r == nil || r.http == nil || ctx == nil || !p.Valid() || p.Scope.ClusterID != r.clusterID {
		return ErrInvalidConfig
	}
	if _, valid := equalitySelector(selector); !valid {
		return ErrInvalidConfig
	}
	scope := p.Scope
	object := workloadfence.Object{
		ClusterID: scope.ClusterID, Namespace: scope.AccountID, NamespaceUID: scope.NamespaceUID,
		Name: scope.EnvironmentID, UID: p.DeploymentUID,
	}
	reader := WorkloadFence{
		scope: namespacedReader{origin: r.origin, http: r.http, namespace: object.Namespace,
			namespaceUID: UID(object.NamespaceUID), matchLabels: selector, credentials: r.credentials, timeout: r.timeout},
		object: object,
		path:   "/apis/apps/v1/namespaces/" + object.Namespace + "/deployments/" + object.Name,
		slot: &WorkloadSlotIdentity{ServiceAccount: scope.ApplicationID,
			ServiceAccountUID: scope.ServiceAccountUID, SelectorLabels: selector},
	}
	_, err := reader.Read(ctx)
	return err
}
