// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// ReadForReplicaSet confirms the current Deployment and the exact ReplicaSet
// that requested a Pod. It reads only the already persisted native parents.
func (r *InstallationWorkloadFenceReader) ReadForReplicaSet(ctx context.Context, key workloadfence.Key,
	receipt WorkloadCreationReceipt, replicaSetName string, replicaSetUID UID, rendered json.RawMessage,
) (workloadfence.ObjectState, error) {
	if !dnsSubdomain(replicaSetName) || !jwsv1.ValidJTI(string(replicaSetUID)) || receipt.Object.UID == string(replicaSetUID) ||
		!validWorkloadMarker(receipt.Marker, "sha256:") || !jwsv1.ValidJTI(receipt.ServiceAccountUID) || !validWorkloadFenceTemplate(rendered) {
		return workloadfence.ObjectState{}, workloadfence.ErrInvalid
	}
	return r.read(ctx, key, receipt.Object, func(ctx context.Context, credential string, current ownedDeployment) error {
		if current.state.ServiceAccountUID != receipt.ServiceAccountUID || current.annotations[WorkloadSlotIntentAnnotation] != receipt.Marker ||
			current.replicas == 0 || !matchesOrdinaryTemplate(current.template, rendered) {
			return ErrPodProvenanceMismatch
		}
		return r.checkCurrentReplicaSet(ctx, credential, current, replicaSetName, replicaSetUID)
	})
}

func (r *InstallationWorkloadFenceReader) checkCurrentReplicaSet(ctx context.Context, credential string,
	deployment ownedDeployment, name string, uid UID,
) error {
	object := deployment.state.Object
	endpoint := r.identity.origin
	endpoint.Path = "/apis/apps/v1/namespaces/" + object.Namespace + "/replicasets/" + name
	raw, _, err := readKubernetesJSON(ctx, r.identity.http, endpoint, credential, maxPageBytes)
	if err != nil {
		return workloadFenceUnavailable(err)
	}
	var replicaSet retirementReplicaSet
	var apiVersion, kind string
	var metadata, spec, template, selector json.RawMessage
	var deleting *time.Time
	if replicaSet.UnmarshalJSON(raw) != nil ||
		readObject(raw, map[string]any{"apiVersion": &apiVersion, "kind": &kind, "metadata": &metadata, "spec": &spec}) != nil ||
		apiVersion != "apps/v1" || kind != "ReplicaSet" ||
		readObject(metadata, map[string]any{"deletionTimestamp": &deleting}) != nil ||
		readObject(spec, map[string]any{"template": &template, "selector": &selector}) != nil {
		return ErrInvalidResponse
	}
	owner := OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: object.Name, UID: UID(object.UID), Controller: true}
	hash := replicaSet.labels[podTemplateHashLabel]
	labels := map[string]string{installationWorkloadEnvironmentLabel: object.Name, podTemplateHashLabel: hash}
	if deleting != nil || replicaSet.namespace != object.Namespace || replicaSet.name != name || replicaSet.uid != uid ||
		replicaSet.replicas == 0 || !slices.Contains(replicaSet.owners, owner) || !labelName.MatchString(hash) ||
		!matchesLabels(replicaSet.labels, labels) || !routedSelectorMatches(selector, labels) {
		return ErrPodProvenanceMismatch
	}
	approved, err := decodeRoutedPodTemplate(deployment.template, "")
	if err != nil {
		return err
	}
	actual, err := decodeRoutedPodTemplate(template, hash)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual.canonical, approved.canonical) {
		return ErrPodShapeMismatch
	}
	return nil
}
