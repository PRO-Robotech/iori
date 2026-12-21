// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// OrdinaryDeploymentFacts contains the observations consumed by the snapshot
// window. Names, Pod specifications, kubelet messages and raw statuses stay
// inside the infrastructure controller.
type OrdinaryDeploymentFacts struct {
	ClusterID                                                     string
	NamespaceUID, ServiceAccountUID, DeploymentUID, ReplicaSetUID UID
	DeploymentResourceVersion, ReplicaSetResourceVersion          ResourceVersion
	OpeningPodListVersion, ClosingPodListVersion                  ResourceVersion
	Cohort                                                        []OrdinaryPodFact
}

type OrdinaryPodFact struct {
	UID                 UID
	ResourceVersion     ResourceVersion
	Ready               bool
	NodeUID             UID    `json:",omitempty"`
	ContainerID         string `json:",omitempty"`
	RuntimeStateVersion string `json:",omitempty"`
}

// OrdinaryFacts is called only after both full LISTs and all the enclosing
// reads of the Deployment and its owners have matched.
func (o RoutedDeploymentObservation) OrdinaryFacts() (OrdinaryDeploymentFacts, error) {
	var empty OrdinaryDeploymentFacts
	facts := OrdinaryDeploymentFacts{
		ClusterID: o.ClusterID, NamespaceUID: o.NamespaceUID, ServiceAccountUID: o.ServiceAccountUID, DeploymentUID: o.DeploymentUID,
		ReplicaSetUID: o.ReplicaSetUID, DeploymentResourceVersion: o.DeploymentResourceVersion, ReplicaSetResourceVersion: o.ReplicaSetResourceVersion,
		OpeningPodListVersion: o.OpeningPodListVersion, ClosingPodListVersion: o.ClosingPodListVersion,
		Cohort: make([]OrdinaryPodFact, 0, len(o.Cohort)),
	}
	next := 0
	for _, member := range o.Cohort {
		fact := OrdinaryPodFact{UID: member.UID, ResourceVersion: member.ResourceVersion, Ready: member.Ready}
		if member.Ready {
			if next >= len(o.Pods) {
				return empty, ErrInvalidResponse
			}
			pod := o.Pods[next]
			next++
			if pod.Name != member.Name || pod.UID != member.UID || pod.ResourceVersion != member.ResourceVersion {
				return empty, ErrInvalidResponse
			}
			// Preserve the original snapshot fingerprint, including the
			// complete ordered init status list, across the trust boundary.
			raw, err := json.Marshal(struct {
				PodShapeDigest string
				App            ContainerStatus
				Init           []ContainerStatus
			}{pod.PodShapeDigest, pod.Container, pod.InitContainerStatuses})
			if err != nil {
				return empty, ErrInvalidResponse
			}
			digest := sha256.Sum256(raw)
			fact.NodeUID, fact.ContainerID = pod.NodeUID, pod.Container.ContainerID
			fact.RuntimeStateVersion = "sha256:" + hex.EncodeToString(digest[:])
		}
		facts.Cohort = append(facts.Cohort, fact)
	}
	if next != len(o.Pods) {
		return empty, ErrInvalidResponse
	}
	return facts, nil
}

// Matches checks the exact binding and the completeness of a publication
// before it can be used as an opening or closing snapshot.
func (o OrdinaryDeploymentFacts) Matches(object workloadfence.Object, serviceAccountUID UID, replicas int32) bool {
	if o.ClusterID != object.ClusterID || o.NamespaceUID != UID(object.NamespaceUID) || o.DeploymentUID != UID(object.UID) ||
		o.ServiceAccountUID != serviceAccountUID || !visibleASCII(string(o.ReplicaSetUID), 512) ||
		!visibleASCII(string(o.DeploymentResourceVersion), 512) || !visibleASCII(string(o.ReplicaSetResourceVersion), 512) ||
		!visibleASCII(string(o.OpeningPodListVersion), 512) || !visibleASCII(string(o.ClosingPodListVersion), 512) ||
		replicas <= 0 || replicas > maxPods || len(o.Cohort) != int(replicas) {
		return false
	}
	seen := make(map[UID]bool, len(o.Cohort))
	ready := false
	for _, pod := range o.Cohort {
		if !visibleASCII(string(pod.UID), 512) || !visibleASCII(string(pod.ResourceVersion), 512) || seen[pod.UID] {
			return false
		}
		seen[pod.UID] = true
		if pod.Ready {
			ready = true
			if !visibleASCII(string(pod.NodeUID), 512) || !validOrdinaryContainerID(pod.ContainerID) ||
				!validWorkloadMarker(pod.RuntimeStateVersion, "sha256:") {
				return false
			}
		} else if pod.NodeUID != "" || pod.ContainerID != "" || pod.RuntimeStateVersion != "" {
			return false
		}
	}
	return ready
}

// CandidateUIDs only selects a witness for the subsequent full observation.
func (r *RoutedDeploymentReader) CandidateUIDs(ctx context.Context) ([]UID, error) {
	list, err := r.ListCandidatePods(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]UID, 0, len(list.Pods))
	for _, pod := range list.Pods {
		if pod.DeletionTimestamp == nil && pod.Ready == ReadyTrue && pod.ServiceAccountName == r.provenance.deployment.ServiceAccountName {
			out = append(out, pod.UID)
		}
	}
	return out, nil
}

// InstallationFenceReader shares the controller's existing protected API
// origin, token source, timeouts and connection pool.
func (r *ProfileIdentityReader) InstallationFenceReader() *InstallationWorkloadFenceReader {
	return &InstallationWorkloadFenceReader{identity: r}
}
