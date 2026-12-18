// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/launchadmission"
)

// ManagedHTTPSReadyPod links a live Pod to the version and container attested
// by the protected ordinary workload snapshot.
type ManagedHTTPSReadyPod struct {
	UID             UID
	ResourceVersion ResourceVersion
	ContainerID     string
}

// ManagedHTTPSTrafficBasis is the complete ready cohort of the accepted
// ordinary workload snapshot for this assignment.
type ManagedHTTPSTrafficBasis struct {
	Revision                               ManagedHTTPSRevision
	ClusterID, NamespaceUID, DeploymentUID string
	Pods                                   []ManagedHTTPSReadyPod
}

// ManagedHTTPSBackend identifies a Pod and the addresses present in the
// Service's EndpointSlices during the probe.
type ManagedHTTPSBackend struct {
	Pod             RouteReferenceObject
	ResourceVersion ResourceVersion
	Addresses       []netip.Addr
}

// ManagedHTTPSTrafficEvidence records the Kubernetes backend set for the
// managed Service throughout the probe. Effective Envoy upstream and in-flight
// traffic require evidence from the edge.
type ManagedHTTPSTrafficEvidence struct {
	Revision                               ManagedHTTPSRevision
	ClusterID, NamespaceUID, DeploymentUID string
	Service                                RouteReferenceObject
	Port                                   uint16
	Backends                               []ManagedHTTPSBackend
}

type managedHTTPSTraffic struct {
	basis ManagedHTTPSTrafficBasis
	pods  map[UID]ManagedHTTPSReadyPod
}

// ValidateFor checks the ready cohort's scope before the issuer can be
// provisioned for it.
func (basis ManagedHTTPSTrafficBasis) ValidateFor(plan *ManagedHTTPSRoute) error {
	_, err := newManagedHTTPSTraffic(plan, basis)
	return err
}

func newManagedHTTPSTraffic(plan *ManagedHTTPSRoute, basis ManagedHTTPSTrafficBasis) (*managedHTTPSTraffic, error) {
	if plan == nil || !basis.Revision.valid() || len(basis.Pods) == 0 || len(basis.Pods) > maxPods {
		return nil, ErrInvalidConfig
	}
	d := plan.target.Deployment
	if basis.ClusterID != d.ClusterID || basis.NamespaceUID != d.NamespaceUID || basis.DeploymentUID != d.UID {
		return nil, ErrManagedHTTPSMismatch
	}
	pods := make(map[UID]ManagedHTTPSReadyPod, len(basis.Pods))
	for _, pod := range basis.Pods {
		_, duplicate := pods[pod.UID]
		if duplicate || !routeReferenceUID(string(pod.UID)) || !validVersion(pod.ResourceVersion) ||
			!visibleASCII(pod.ContainerID, 512) {
			return nil, ErrInvalidConfig
		}
		pods[pod.UID] = pod
	}
	basis.Pods = nil
	return &managedHTTPSTraffic{basis: basis, pods: pods}, nil
}

type managedHTTPSTrafficRead struct {
	pods, slices managedHTTPSCollectionSnapshot
	replicaSet   routeReferenceStamp
	backends     []ManagedHTTPSBackend
}

type managedHTTPSPodEndpoint struct {
	pod      RouteReferenceObject
	nodeName string
}

func (t *managedHTTPSTraffic) read(ctx context.Context, observer *ManagedHTTPSObserver, token string,
	plan *ManagedHTTPSRoute, deployment, service managedHTTPSDocument,
) (managedHTTPSTrafficRead, error) {
	var result managedHTTPSTrafficRead
	template, err := t.readyDeployment(deployment)
	if err != nil {
		return result, err
	}
	families, err := managedHTTPSServiceFamilies(service.spec)
	if err != nil {
		return result, err
	}
	podList, sliceList := managedHTTPSCollections(plan)
	addresses := make(map[netip.Addr]managedHTTPSPodEndpoint, len(t.pods)*len(families))
	var controller OwnerReference
	var hash string
	result.pods, err = observer.readTrafficCollection(ctx, token, podList, "", func(raw json.RawMessage) error {
		var pod podJSON
		if pod.UnmarshalJSON(raw) != nil {
			return ErrInvalidResponse
		}
		if pod.Phase == PodSucceeded || pod.Phase == PodFailed {
			return nil
		}
		backend, owner, podHash, err := t.readyPod(pod, raw, plan, families)
		if err != nil {
			return err
		}
		if controller.UID != "" && (owner != controller || podHash != hash) {
			return ErrManagedHTTPSMismatch
		}
		controller, hash = owner, podHash
		for _, ip := range backend.Addresses {
			if _, duplicate := addresses[ip]; duplicate {
				return ErrManagedHTTPSMismatch
			}
			addresses[ip] = managedHTTPSPodEndpoint{pod: backend.Pod, nodeName: pod.NodeName}
		}
		result.backends = append(result.backends, backend)
		return nil
	})
	if err != nil {
		return managedHTTPSTrafficRead{}, fmt.Errorf("managed HTTPS Pods: %w", err)
	}
	if len(result.backends) != len(t.pods) {
		return managedHTTPSTrafficRead{}, fmt.Errorf("%w: incomplete ready Pod cohort", ErrManagedHTTPSPending)
	}
	slices.SortFunc(result.backends, func(a, b ManagedHTTPSBackend) int { return strings.Compare(a.Pod.Name, b.Pod.Name) })
	result.replicaSet, err = observer.readTrafficReplicaSet(ctx, token, plan, controller, hash, template, int32(len(t.pods)))
	if err != nil {
		return managedHTTPSTrafficRead{}, fmt.Errorf("managed HTTPS ReplicaSet: %w", err)
	}
	result.slices, err = observer.readTrafficCollection(ctx, token, sliceList, "", func(raw json.RawMessage) error {
		return verifyManagedHTTPSEndpointSlice(raw, plan, service.stamp.uid, families, addresses)
	})
	if err != nil {
		return managedHTTPSTrafficRead{}, fmt.Errorf("managed HTTPS EndpointSlices: %w", err)
	}
	if len(addresses) != 0 {
		return managedHTTPSTrafficRead{}, fmt.Errorf("%w: incomplete EndpointSlice backend set", ErrManagedHTTPSPending)
	}
	return result, nil
}

func (t *managedHTTPSTraffic) readyDeployment(deployment managedHTTPSDocument) ([]byte, error) {
	var template json.RawMessage
	var desired int32
	if readObject(deployment.spec, map[string]any{"replicas": &desired, "template": &template}) != nil {
		return nil, ErrInvalidResponse
	}
	counts, err := decodeRoutedReplicaStatus(deployment.status)
	if err != nil {
		return nil, err
	}
	if desired != int32(len(t.pods)) || counts.observed != int64(deployment.stamp.generation) ||
		counts.total != desired || counts.ready != desired || counts.updated != desired || counts.terminating != 0 {
		return nil, fmt.Errorf("%w: Deployment has not reached the accepted ready cohort", ErrManagedHTTPSPending)
	}
	shape, err := decodeRoutedPodTemplate(template, "")
	if err != nil {
		return nil, err
	}
	if !t.matchesRevision(shape.annotations) {
		return nil, fmt.Errorf("%w: Deployment template revision", ErrManagedHTTPSMismatch)
	}
	return shape.canonical, nil
}

func (t *managedHTTPSTraffic) matchesRevision(annotations podLabels) bool {
	return annotations[launchadmission.GenerationAnnotation] == strconv.FormatInt(t.basis.Revision.Generation, 10) &&
		annotations[launchadmission.RevisionAnnotation] == strconv.FormatInt(t.basis.Revision.Revision, 10)
}

func (t *managedHTTPSTraffic) readyPod(pod podJSON, raw json.RawMessage, plan *ManagedHTTPSRoute,
	families map[string]bool,
) (ManagedHTTPSBackend, OwnerReference, string, error) {
	var backend ManagedHTTPSBackend
	var owner OwnerReference
	want, found := t.pods[pod.UID]
	if !found || pod.HostNetwork || !dnsSubdomain(pod.NodeName) ||
		pod.ServiceAccountName != plan.target.Address.ApplicationID {
		return backend, owner, "", ErrManagedHTTPSMismatch
	}
	if pod.ResourceVersion != want.ResourceVersion || pod.DeletionTimestamp != nil ||
		pod.Ready != ReadyTrue || pod.Phase != PodRunning {
		return backend, owner, "", fmt.Errorf("%w: Pod changed after its ready workload snapshot", ErrManagedHTTPSPending)
	}
	for _, ref := range pod.OwnerReferences {
		if ref.Controller {
			owner = ref
		}
	}
	hash := pod.labels[podTemplateHashLabel]
	if owner.Kind != "ReplicaSet" || owner.APIVersion != "apps/v1" || !dnsSubdomain(owner.Name) ||
		!routeReferenceUID(string(owner.UID)) || !labelName.MatchString(hash) {
		return backend, owner, "", ErrManagedHTTPSMismatch
	}
	app := slices.IndexFunc(pod.ContainerStatuses, func(status ContainerStatus) bool { return status.Name == "app" })
	if app < 0 || !pod.ContainerStatuses[app].Ready || pod.ContainerStatuses[app].State != ContainerRunning ||
		pod.ContainerStatuses[app].ContainerID != want.ContainerID {
		return backend, owner, "", ErrManagedHTTPSMismatch
	}
	var metadata json.RawMessage
	var annotations podLabels
	if readObject(raw, map[string]any{"metadata": &metadata}) != nil ||
		readObject(metadata, map[string]any{"annotations": &annotations}) != nil || !t.matchesRevision(annotations) {
		return backend, owner, "", ErrManagedHTTPSMismatch
	}
	addresses, err := managedHTTPSPodAddresses(raw, pod.podIP, families)
	if err != nil {
		return backend, owner, "", err
	}
	return ManagedHTTPSBackend{
		Pod:             RouteReferenceObject{Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID)},
		ResourceVersion: pod.ResourceVersion, Addresses: addresses,
	}, owner, hash, nil
}

func (o *ManagedHTTPSObserver) readTrafficReplicaSet(ctx context.Context, token string, plan *ManagedHTTPSRoute,
	owner OwnerReference, hash string, template []byte, replicas int32,
) (routeReferenceStamp, error) {
	d := plan.target.Deployment
	ref := routeReferenceResource{"apps", "apps/v1", "ReplicaSet", "replicasets", d.Namespace, owner.Name}
	doc, err := o.read(ctx, token, managedHTTPSIdentity{ref, string(owner.UID)})
	if err != nil {
		return routeReferenceStamp{}, err
	}
	directOwner := OwnerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: d.Name, UID: UID(d.UID), Controller: true}
	if !slices.Contains(doc.ownerReferences, directOwner) || !matchesLabels(doc.labels, plan.target.Selector) ||
		doc.labels[podTemplateHashLabel] != hash {
		return routeReferenceStamp{}, ErrManagedHTTPSMismatch
	}
	var selector, rawTemplate json.RawMessage
	var desired int32
	if readObject(doc.spec, map[string]any{"replicas": &desired, "selector": &selector, "template": &rawTemplate}) != nil {
		return routeReferenceStamp{}, ErrInvalidResponse
	}
	labels := maps.Clone(plan.target.Selector)
	labels[podTemplateHashLabel] = hash
	shape, err := decodeRoutedPodTemplate(rawTemplate, hash)
	if err != nil || !routedSelectorMatches(selector, labels) || !bytes.Equal(shape.canonical, template) {
		return routeReferenceStamp{}, ErrManagedHTTPSMismatch
	}
	counts, err := decodeRoutedReplicaStatus(doc.status)
	if err != nil {
		return routeReferenceStamp{}, err
	}
	if doc.stamp.generation == 0 || counts.observed != int64(doc.stamp.generation) ||
		desired != replicas || counts.total != replicas || counts.ready != replicas || counts.terminating != 0 {
		return routeReferenceStamp{}, ErrManagedHTTPSPending
	}
	return doc.stamp, nil
}
