// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"
	"unicode/utf8"
)

const podTemplateHashLabel = "pod-template-hash"

var ErrInvalidRoutedDeploymentQuery = errors.New("invalid expected routed Deployment")

// RoutedDeploymentConfig pins the installed cluster, Deployment and workload
// ServiceAccount. The credential needs GET access to the pinned Namespace,
// ServiceAccount and Deployment, and LIST access to ReplicaSets and Pods.
// Installation admission protects controller references and reserves the
// Deployment's labels for its ReplicaSets and Pods.
type RoutedDeploymentConfig struct {
	PodProvenanceConfig
	ClusterID     string
	ContainerName string
}

// RoutedDeploymentQuery describes the committed command and expected Pod
// template markers from the trusted deployment plan.
type RoutedDeploymentQuery struct {
	CommandMarker string
	Annotations   map[string]string
	Replicas      int32
}

// RoutedDeploymentObservation contains persisted Kubernetes facts. ClusterID
// identifies the configured TLS API origin. Pods are sorted by name.
type RoutedDeploymentObservation struct {
	ClusterID                 string
	NamespaceUID              UID
	DeploymentUID             UID
	DeploymentResourceVersion ResourceVersion
	ReplicaSetUID             UID
	ReplicaSetResourceVersion ResourceVersion
	Pods                      []RoutedDeploymentPod
}

type RoutedDeploymentPod struct {
	Pod
	Container ContainerStatus
}

type RoutedDeploymentReader struct {
	provenance    *PodProvenanceReader
	clusterID     string
	containerName string
	selector      string
}

func NewRoutedDeploymentReader(cfg RoutedDeploymentConfig) (*RoutedDeploymentReader, error) {
	if cfg.Deployment == nil || !visibleASCII(cfg.ClusterID, 512) || !dnsLabel.MatchString(cfg.ContainerName) {
		return nil, ErrInvalidConfig
	}
	if _, exists := cfg.MatchLabels[podTemplateHashLabel]; exists {
		return nil, ErrInvalidConfig
	}
	provenance, err := NewPodProvenanceReader(cfg.PodProvenanceConfig)
	if err != nil {
		return nil, err
	}
	selector, _ := equalitySelector(provenance.matchLabels)
	return &RoutedDeploymentReader{
		provenance: provenance, clusterID: cfg.ClusterID, containerName: cfg.ContainerName, selector: selector,
	}, nil
}

// Observe brackets two complete Most Recent Pod lists with stable ReplicaSet
// lists and Deployment reads. Only exact object versions enter the result.
// Namespace and ServiceAccount lifetime checks enclose the entire observation.
func (r *RoutedDeploymentReader) Observe(ctx context.Context, query RoutedDeploymentQuery) (RoutedDeploymentObservation, error) {
	if r == nil || r.provenance == nil {
		return RoutedDeploymentObservation{}, ErrInvalidConfig
	}
	if !query.valid() {
		return RoutedDeploymentObservation{}, ErrInvalidRoutedDeploymentQuery
	}
	scope := r.provenance
	pin := scope.deployment
	ctx, cancel := context.WithTimeout(ctx, scope.timeout)
	defer cancel()
	credential, err := readCredential(ctx, scope.credentials)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if err := scope.verifyNamespace(ctx, credential); err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if err := scope.verifyServiceAccount(ctx, credential, pin.ServiceAccountName, pin.ServiceAccountUID); err != nil {
		return RoutedDeploymentObservation{}, err
	}
	deployment, err := r.readDeployment(ctx, credential, query)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	replicaSets, err := r.readRoutedReplicaSets(ctx, credential, query, deployment)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	pods, err := r.readRoutedPods(ctx, credential, query, deployment.main, replicaSets.current)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	recheckedPods, err := r.readRoutedPods(ctx, credential, query, deployment.main, replicaSets.current)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if !slices.EqualFunc(pods, recheckedPods, sameRoutedPodVersion) {
		return RoutedDeploymentObservation{}, ErrPodProvenanceMismatch
	}
	recheckedSets, err := r.readRoutedReplicaSets(ctx, credential, query, deployment)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if recheckedSets.current != replicaSets.current || !maps.Equal(recheckedSets.versions, replicaSets.versions) {
		return RoutedDeploymentObservation{}, ErrPodProvenanceMismatch
	}
	recheckedDeployment, err := r.readDeployment(ctx, credential, query)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if recheckedDeployment.version != deployment.version {
		return RoutedDeploymentObservation{}, ErrPodProvenanceMismatch
	}
	if err := scope.verifyServiceAccount(ctx, credential, pin.ServiceAccountName, pin.ServiceAccountUID); err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if err := scope.verifyNamespace(ctx, credential); err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if ctx.Err() != nil {
		return RoutedDeploymentObservation{}, unavailable(ctx)
	}
	return RoutedDeploymentObservation{
		ClusterID: r.clusterID, NamespaceUID: scope.namespaceUID, DeploymentUID: pin.UID,
		DeploymentResourceVersion: deployment.version, ReplicaSetUID: replicaSets.current.owner.UID,
		ReplicaSetResourceVersion: replicaSets.versions[replicaSets.current.owner.UID], Pods: pods,
	}, nil
}

func (q RoutedDeploymentQuery) valid() bool {
	if q.Replicas <= 0 || q.Replicas > maxPods || !validWorkloadMarker(q.CommandMarker, "cmd-") || len(q.Annotations) == 0 {
		return false
	}
	var size int
	for key, value := range q.Annotations {
		size += len(key) + len(value)
		if size > maxPageBytes || !validMetadataKey(key) || !utf8.ValidString(value) {
			return false
		}
	}
	return true
}

type routedDeployment struct {
	version  ResourceVersion
	template []byte
	main     routedContainer
}

func (r *RoutedDeploymentReader) readDeployment(ctx context.Context, credential string, query RoutedDeploymentQuery) (routedDeployment, error) {
	scope := r.provenance
	pin := scope.deployment
	path := "/apis/apps/v1/namespaces/" + scope.namespace + "/deployments/" + pin.Name
	raw, err := scope.readJSON(ctx, credential, path)
	if err != nil {
		return routedDeployment{}, err
	}
	var kind, apiVersion, name, namespace string
	var uid UID
	var version ResourceVersion
	var metadata, spec, status, selector, template json.RawMessage
	var labels, annotations podLabels
	var deleting *time.Time
	var generation int64
	var desired *int32
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &apiVersion, "metadata": &metadata, "spec": &spec, "status": &status,
	}) != nil || kind != "Deployment" || apiVersion != "apps/v1" ||
		readObject(metadata, map[string]any{
			"name": &name, "namespace": &namespace, "uid": &uid, "resourceVersion": &version, "generation": &generation,
			"deletionTimestamp": &deleting, "labels": &labels, "annotations": &annotations,
		}) != nil || !validVersion(version) || generation <= 0 ||
		readObject(spec, map[string]any{"replicas": &desired, "selector": &selector, "template": &template}) != nil ||
		desired == nil || *desired < 0 {
		return routedDeployment{}, ErrInvalidResponse
	}
	if name != pin.Name || namespace != scope.namespace || uid != pin.UID || deleting != nil ||
		!matchesLabels(labels, scope.matchLabels) || annotations[WorkloadCommandAnnotation] != query.CommandMarker ||
		*desired != query.Replicas || !routedSelectorMatches(selector, scope.matchLabels) {
		return routedDeployment{}, ErrPodProvenanceMismatch
	}
	counts, err := decodeRoutedReplicaStatus(status)
	if err != nil {
		return routedDeployment{}, err
	}
	if counts.observed != generation || counts.total != *desired || counts.ready != *desired ||
		counts.updated != *desired || counts.terminating != 0 {
		return routedDeployment{}, ErrPodProvenanceMismatch
	}
	shape, err := decodeRoutedPodTemplate(template, "")
	if err != nil {
		return routedDeployment{}, err
	}
	main, ok := shape.main(r.containerName)
	if !ok || shape.account != pin.ServiceAccountName || !matchesLabels(shape.labels, scope.matchLabels) ||
		!matchesLabels(shape.annotations, query.Annotations) {
		return routedDeployment{}, ErrPodProvenanceMismatch
	}
	return routedDeployment{version: version, template: shape.canonical, main: main}, nil
}

func routedSelectorMatches(raw json.RawMessage, labels map[string]string) bool {
	slot := WorkloadSlotIdentity{SelectorLabels: labels}
	return slot.matchesSelector(raw)
}

type routedReplicaStatus struct {
	observed    int64
	total       int32
	ready       int32
	updated     int32
	terminating int32
}

func decodeRoutedReplicaStatus(raw json.RawMessage) (routedReplicaStatus, error) {
	var status routedReplicaStatus
	if readObject(raw, map[string]any{
		"observedGeneration": &status.observed, "replicas": &status.total, "readyReplicas": &status.ready,
		"updatedReplicas": &status.updated, "terminatingReplicas": &status.terminating,
	}) != nil || status.observed < 0 || status.total < 0 || status.ready < 0 || status.updated < 0 || status.terminating < 0 {
		return routedReplicaStatus{}, ErrInvalidResponse
	}
	return status, nil
}

func (r *RoutedDeploymentReader) readRoutedPods(ctx context.Context, credential string, query RoutedDeploymentQuery,
	main routedContainer, current routedReplicaSet,
) ([]RoutedDeploymentPod, error) {
	scope := r.provenance
	pods := make([]RoutedDeploymentPod, 0, query.Replicas)
	err := r.listRoutedObjects(ctx, credential, scope.coreNamespacePath()+"/pods", "v1", "PodList",
		func(raw json.RawMessage) (string, UID, error) {
			var pod podJSON
			if pod.decode(raw, false) != nil || pod.Namespace != scope.namespace || !matchesLabels(pod.labels, scope.matchLabels) {
				return "", "", ErrInvalidResponse
			}
			if pod.Phase == PodSucceeded || pod.Phase == PodFailed {
				return pod.Name, pod.UID, nil
			}
			if len(pods) == int(query.Replicas) || pod.Phase != PodRunning || pod.Ready != ReadyTrue ||
				pod.DeletionTimestamp != nil || pod.HostNetwork || !dnsSubdomain(pod.NodeName) ||
				pod.labels[podTemplateHashLabel] != current.hash || !slices.Contains(pod.OwnerReferences, current.owner) {
				return "", "", ErrPodProvenanceMismatch
			}
			var shape routedPodShape
			if err := shape.decode(raw); err != nil {
				return "", "", err
			}
			seen, ok := shape.main(main.Name)
			if !ok || !main.matches(seen) || shape.account != scope.deployment.ServiceAccountName ||
				!matchesLabels(shape.annotations, query.Annotations) {
				return "", "", ErrPodProvenanceMismatch
			}
			index := slices.IndexFunc(pod.ContainerStatuses, func(status ContainerStatus) bool { return status.Name == main.Name })
			if index == -1 {
				return "", "", ErrPodProvenanceMismatch
			}
			container := pod.ContainerStatuses[index]
			if !container.Ready || container.State != ContainerRunning || container.RunningSince == nil ||
				container.RunningSince.IsZero() || !visibleASCII(container.ContainerID, 512) {
				return "", "", ErrPodProvenanceMismatch
			}
			pods = append(pods, RoutedDeploymentPod{Pod: pod.Pod, Container: container})
			return pod.Name, pod.UID, nil
		})
	if err != nil {
		return nil, err
	}
	if len(pods) != int(query.Replicas) {
		return nil, ErrPodProvenanceMismatch
	}
	slices.SortFunc(pods, func(a, b RoutedDeploymentPod) int { return cmp.Compare(a.Name, b.Name) })
	return pods, nil
}

func sameRoutedPodVersion(a, b RoutedDeploymentPod) bool {
	return a.Name == b.Name && a.UID == b.UID && a.ResourceVersion == b.ResourceVersion
}
