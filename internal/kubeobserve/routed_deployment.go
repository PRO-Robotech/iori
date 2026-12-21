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

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/spec"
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
	// ManifestReference opts into the Kubernetes observation profile for a
	// selected platform manifest verified by the registry authority.
	ManifestReference string
	// Ordinary verifies the exact sealed template and kubelet readiness for
	// a Deployment whose status does not depend on a managed route.
	Ordinary *OrdinaryDeploymentProof
	// AllowZeroReady is used by the live ordinary status veto. The full
	// installed cohort must still be stable and explicitly NotReady.
	AllowZeroReady bool
}

// RoutedDeploymentObservation contains persisted Kubernetes facts. ClusterID
// identifies the configured TLS API origin. Cohort contains all live Pods of
// the declared Deployment. Pods contains the positively Ready subset with
// runtime coordinates. Both lists are sorted by name.
type RoutedDeploymentObservation struct {
	ClusterID                 string
	NamespaceUID              UID
	ServiceAccountUID         UID
	DeploymentUID             UID
	DeploymentResourceVersion ResourceVersion
	ReplicaSetUID             UID
	ReplicaSetResourceVersion ResourceVersion
	OpeningPodListVersion     ResourceVersion
	ClosingPodListVersion     ResourceVersion
	Cohort                    []RoutedDeploymentPodVersion
	Pods                      []RoutedDeploymentPod
	ObservedAt                time.Time
}

// RoutedDeploymentPodVersion identifies a live Pod and its observed readiness.
type RoutedDeploymentPodVersion struct {
	Name            string
	UID             UID
	ResourceVersion ResourceVersion
	Ready           bool
}

type RoutedDeploymentPod struct {
	Pod
	Container      ContainerStatus
	NodeUID        UID
	PodShapeDigest string
}

type RoutedDeploymentReader struct {
	provenance    *PodProvenanceReader
	clusterID     string
	containerName string
	selector      string
	observedNode  func(context.Context, string) (UID, error)
}

func NewRoutedDeploymentReader(cfg RoutedDeploymentConfig) (*RoutedDeploymentReader, error) {
	if cfg.Deployment == nil || !visibleASCII(cfg.ClusterID, 512) || !nameform.OK(cfg.ContainerName) {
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

func (r *RoutedDeploymentReader) CloseIdleConnections() {
	r.provenance.http.CloseIdleConnections()
}

// Observe brackets two complete Most Recent Pod lists with stable ReplicaSet
// lists and Deployment reads. Only exact object versions enter the result.
// Namespace and ServiceAccount lifetime checks enclose the entire observation.
func (r *RoutedDeploymentReader) Observe(ctx context.Context, query RoutedDeploymentQuery) (RoutedDeploymentObservation, error) {
	if r == nil || r.provenance == nil {
		return RoutedDeploymentObservation{}, ErrInvalidConfig
	}
	if !query.valid() || (query.Ordinary != nil && r.containerName != "app") {
		return RoutedDeploymentObservation{}, ErrInvalidRoutedDeploymentQuery
	}
	scope := r.provenance
	pin := scope.deployment
	ctx, cancel := context.WithTimeout(ctx, scope.timeout)
	defer cancel()
	query.Ordinary.reportStep("kubernetes_credential")
	credential, err := readCredential(ctx, scope.credentials)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	query.Ordinary.reportStep("kubernetes_namespace_open")
	if err := scope.verifyNamespace(ctx, credential); err != nil {
		return RoutedDeploymentObservation{}, err
	}
	query.Ordinary.reportStep("kubernetes_service_account_open")
	if err := scope.verifyServiceAccount(ctx, credential, pin.ServiceAccountName, pin.ServiceAccountUID); err != nil {
		return RoutedDeploymentObservation{}, err
	}
	query.Ordinary.reportStep("kubernetes_deployment_open")
	deployment, err := r.readDeployment(ctx, credential, query)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	query.Ordinary.reportStep("kubernetes_replica_sets_open")
	replicaSets, err := r.readRoutedReplicaSets(ctx, credential, query, deployment)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	query.Ordinary.reportStep("kubernetes_pods_open")
	pods, err := r.readRoutedPods(ctx, credential, query, deployment, replicaSets.current)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if query.Ordinary != nil {
		query.Ordinary.reportStep("kubernetes_nodes")
		if err := r.readOrdinaryNodes(ctx, credential, pods.ready); err != nil {
			return RoutedDeploymentObservation{}, err
		}
	}
	observedAt := time.Now().UTC()
	query.Ordinary.reportStep("kubernetes_pods_close")
	recheckedPods, err := r.readRoutedPods(ctx, credential, query, deployment, replicaSets.current)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if !slices.Equal(pods.cohort, recheckedPods.cohort) {
		return RoutedDeploymentObservation{}, ErrPodProvenanceMismatch
	}
	query.Ordinary.reportStep("kubernetes_replica_sets_close")
	recheckedSets, err := r.readRoutedReplicaSets(ctx, credential, query, deployment)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if recheckedSets.current != replicaSets.current || !maps.Equal(recheckedSets.versions, replicaSets.versions) {
		return RoutedDeploymentObservation{}, ErrPodProvenanceMismatch
	}
	query.Ordinary.reportStep("kubernetes_deployment_close")
	recheckedDeployment, err := r.readDeployment(ctx, credential, query)
	if err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if recheckedDeployment.version != deployment.version || recheckedDeployment.ready != deployment.ready {
		return RoutedDeploymentObservation{}, ErrPodProvenanceMismatch
	}
	query.Ordinary.reportStep("kubernetes_service_account_close")
	if err := scope.verifyServiceAccount(ctx, credential, pin.ServiceAccountName, pin.ServiceAccountUID); err != nil {
		return RoutedDeploymentObservation{}, err
	}
	query.Ordinary.reportStep("kubernetes_namespace_close")
	if err := scope.verifyNamespace(ctx, credential); err != nil {
		return RoutedDeploymentObservation{}, err
	}
	if ctx.Err() != nil {
		return RoutedDeploymentObservation{}, unavailable(ctx)
	}
	return RoutedDeploymentObservation{
		ClusterID: r.clusterID, NamespaceUID: scope.namespaceUID, ServiceAccountUID: pin.ServiceAccountUID, DeploymentUID: pin.UID,
		DeploymentResourceVersion: deployment.version, ReplicaSetUID: replicaSets.current.owner.UID,
		ReplicaSetResourceVersion: replicaSets.versions[replicaSets.current.owner.UID],
		OpeningPodListVersion:     pods.version, ClosingPodListVersion: recheckedPods.version, Cohort: pods.cohort, Pods: pods.ready,
		ObservedAt: observedAt,
	}, nil
}

func (q RoutedDeploymentQuery) valid() bool {
	if q.Replicas <= 0 || q.Replicas > maxPods || !validWorkloadMarker(q.CommandMarker, "cmd-") || len(q.Annotations) == 0 {
		return false
	}
	if q.ManifestReference != "" {
		if _, err := spec.ParseImage(q.ManifestReference); err != nil {
			return false
		}
	}
	if q.Ordinary != nil && (q.ManifestReference == "" || q.Ordinary.VerifyPod == nil ||
		!validWorkloadFenceTemplate(q.Ordinary.RenderedTemplate)) {
		return false
	}
	if q.AllowZeroReady && (q.ManifestReference == "" || q.Ordinary != nil) {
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
	ready    int32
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
	if counts.observed != generation || counts.total != *desired || (counts.ready == 0 && !query.AllowZeroReady) || counts.ready > *desired ||
		counts.updated != *desired || counts.terminating != 0 {
		return routedDeployment{}, ErrPodProvenanceMismatch
	}
	shape, err := decodeRoutedPodTemplate(template, "")
	if err != nil {
		return routedDeployment{}, err
	}
	main, ok := shape.main(r.containerName)
	if !ok || shape.account != pin.ServiceAccountName || !matchesLabels(shape.labels, scope.matchLabels) ||
		(query.ManifestReference != "" && main.Image != query.ManifestReference) ||
		!matchesLabels(shape.annotations, query.Annotations) {
		return routedDeployment{}, ErrPodProvenanceMismatch
	}
	if query.Ordinary != nil && !matchesOrdinaryTemplate(template, query.Ordinary.RenderedTemplate) {
		return routedDeployment{}, ErrPodShapeMismatch
	}
	return routedDeployment{version: version, template: shape.canonical, main: main, ready: counts.ready}, nil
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

type routedPodPopulation struct {
	version ResourceVersion
	cohort  []RoutedDeploymentPodVersion
	ready   []RoutedDeploymentPod
}

func (r *RoutedDeploymentReader) readRoutedPods(ctx context.Context, credential string, query RoutedDeploymentQuery,
	deployment routedDeployment, current routedReplicaSet,
) (routedPodPopulation, error) {
	scope := r.provenance
	main := deployment.main
	population := routedPodPopulation{
		cohort: make([]RoutedDeploymentPodVersion, 0, query.Replicas),
		ready:  make([]RoutedDeploymentPod, 0, deployment.ready),
	}
	version, err := r.listRoutedObjects(ctx, credential, scope.coreNamespacePath()+"/pods", "v1", "PodList",
		func(raw json.RawMessage) (string, UID, error) {
			var pod podJSON
			if pod.decode(raw, false) != nil || pod.Namespace != scope.namespace || !matchesLabels(pod.labels, scope.matchLabels) {
				return "", "", ErrInvalidResponse
			}
			if pod.Phase == PodSucceeded || pod.Phase == PodFailed {
				return pod.Name, pod.UID, nil
			}
			if len(population.cohort) == int(query.Replicas) || (pod.Phase != PodRunning && pod.Phase != PodPending) ||
				(pod.Ready != ReadyTrue && pod.Ready != ReadyFalse) ||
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
			var podDigest string
			if query.Ordinary != nil {
				digest, err := query.Ordinary.verifyPod(raw)
				if err != nil {
					return "", "", err
				}
				podDigest = digest
			}
			population.cohort = append(population.cohort, RoutedDeploymentPodVersion{
				Name: pod.Name, UID: pod.UID, ResourceVersion: pod.ResourceVersion, Ready: pod.Ready == ReadyTrue,
			})
			if pod.Ready == ReadyFalse {
				return pod.Name, pod.UID, nil
			}
			index := slices.IndexFunc(pod.ContainerStatuses, func(status ContainerStatus) bool { return status.Name == main.Name })
			if pod.Phase != PodRunning || index == -1 {
				return "", "", ErrPodProvenanceMismatch
			}
			container := pod.ContainerStatuses[index]
			if !container.Ready || container.State != ContainerRunning || container.RunningSince == nil ||
				container.RunningSince.IsZero() || !visibleASCII(container.ContainerID, 512) {
				return "", "", ErrPodProvenanceMismatch
			}
			if query.ManifestReference != "" && !matchesApplicationRuntimeImage(container, query.ManifestReference, query.Ordinary) {
				return "", "", ErrPodProvenanceMismatch
			}
			if query.Ordinary != nil && !ordinaryPodReady(raw, pod.Pod, container, query.Ordinary) {
				return "", "", ErrPodProvenanceMismatch
			}
			population.ready = append(population.ready, RoutedDeploymentPod{Pod: pod.Pod, Container: container, PodShapeDigest: podDigest})
			return pod.Name, pod.UID, nil
		})
	if err != nil {
		return routedPodPopulation{}, err
	}
	if len(population.cohort) != int(query.Replicas) || len(population.ready) != int(deployment.ready) {
		return routedPodPopulation{}, ErrPodProvenanceMismatch
	}
	population.version = version
	slices.SortFunc(population.cohort, func(a, b RoutedDeploymentPodVersion) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(population.ready, func(a, b RoutedDeploymentPod) int { return cmp.Compare(a.Name, b.Name) })
	return population, nil
}
