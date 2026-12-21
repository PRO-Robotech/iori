// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"golang.org/x/sync/errgroup"
)

var errParentResourceVersionChanged = fmt.Errorf("%w: Kubernetes workload parent changed resource version", ErrPodProvenanceMismatch)

// DeploymentProvenancePin identifies the installed Deployment and the exact
// ServiceAccount lifetime it uses. Its namespace and API origin come from the
// reader configuration. The reader needs GET access to this Deployment and
// its ReplicaSets. Admission and RBAC protect ownership metadata from forgery.
type DeploymentProvenancePin struct {
	Name               string
	UID                UID
	ServiceAccountName string
	ServiceAccountUID  UID
}

func (p DeploymentProvenancePin) valid() bool {
	return dnsSubdomain(p.Name) && visibleASCII(string(p.UID), 512) &&
		dnsSubdomain(p.ServiceAccountName) && visibleASCII(string(p.ServiceAccountUID), 512)
}

func (p DeploymentProvenancePin) accepts(query PodProvenanceQuery) bool {
	return query.Owner.Kind == "ReplicaSet" && query.ServiceAccountName == p.ServiceAccountName &&
		query.ServiceAccountUID == p.ServiceAccountUID
}

// DeploymentProvenance binds the Pod's direct ReplicaSet controller to the
// pinned Deployment. Both versions were stable across the Pod reads.
type DeploymentProvenance struct {
	Name                      string
	UID                       UID
	ResourceVersion           ResourceVersion
	ReplicaSetResourceVersion ResourceVersion
}

func (r *PodProvenanceReader) readDeploymentPod(ctx context.Context, credential string, query PodProvenanceQuery, verify func(json.RawMessage) error) (PodProvenance, error) {
	deployment := OwnerReference{
		APIVersion: "apps/v1", Kind: "Deployment", Name: r.deployment.Name, UID: r.deployment.UID, Controller: true,
	}
	parents, err := r.readDeploymentParents(ctx, credential, deployment, query.Owner, verify != nil)
	if err != nil {
		return PodProvenance{}, err
	}
	observation, err := r.readPod(ctx, credential, query, verify, nil)
	if err != nil {
		return PodProvenance{}, err
	}

	// Both verified parents enclose the same interval between the Pod reads.
	query.ResourceVersion = observation.Pod.ResourceVersion
	if _, err := r.readPod(ctx, credential, query, nil, nil); err != nil {
		return PodProvenance{}, err
	}
	current, err := r.readDeploymentParents(ctx, credential, deployment, query.Owner, verify != nil)
	if err != nil {
		return PodProvenance{}, err
	}
	if current != parents {
		return PodProvenance{}, errParentResourceVersionChanged
	}
	observation.Deployment = parents
	return observation, nil
}

func (r *PodProvenanceReader) readDeploymentParents(ctx context.Context, credential string, deployment, replicaSet OwnerReference, verifySelector bool) (DeploymentProvenance, error) {
	parents := DeploymentProvenance{Name: deployment.Name, UID: deployment.UID}
	checks, checking := errgroup.WithContext(ctx)
	checks.Go(func() error {
		version, _, err := r.readAppsController(checking, credential, "deployments", deployment, verifySelector)
		parents.ResourceVersion = version
		return err
	})
	checks.Go(func() error {
		version, err := r.readReplicaSet(checking, credential, replicaSet, deployment)
		parents.ReplicaSetResourceVersion = version
		return err
	})
	if err := checks.Wait(); err != nil {
		return DeploymentProvenance{}, err
	}
	return parents, nil
}

func (r *PodProvenanceReader) readReplicaSet(ctx context.Context, credential string, replicaSet, deployment OwnerReference) (ResourceVersion, error) {
	version, owners, err := r.readAppsController(ctx, credential, "replicasets", replicaSet, false)
	if err != nil {
		return "", err
	}
	if !slices.Contains(owners, deployment) {
		return "", ErrPodProvenanceMismatch
	}
	return version, nil
}

func (r *PodProvenanceReader) readAppsController(ctx context.Context, credential, resource string, expected OwnerReference, verifySelector bool) (ResourceVersion, []OwnerReference, error) {
	path := "/apis/apps/v1/namespaces/" + r.namespace + "/" + resource + "/" + expected.Name
	raw, err := r.readJSON(ctx, credential, path)
	if err != nil {
		return "", nil, err
	}
	var kind, apiVersion string
	var metadata json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &apiVersion, "metadata": &metadata,
	}) != nil || kind != expected.Kind || apiVersion != "apps/v1" {
		return "", nil, ErrInvalidResponse
	}
	var name, namespace string
	var uid UID
	var version ResourceVersion
	var owners []OwnerReference
	var deleting *time.Time
	if readObject(metadata, map[string]any{
		"name": &name, "namespace": &namespace, "uid": &uid, "resourceVersion": &version,
		"ownerReferences": &owners, "deletionTimestamp": &deleting,
	}) != nil || !dnsSubdomain(name) || !nameform.OK(namespace) ||
		!visibleASCII(string(uid), 512) || !validVersion(version) || !validOwnerReferences(owners) {
		return "", nil, ErrInvalidResponse
	}
	if name != expected.Name || namespace != r.namespace || uid != expected.UID || deleting != nil {
		return "", nil, ErrPodProvenanceMismatch
	}
	if verifySelector {
		var spec, selector json.RawMessage
		if readObject(raw, map[string]any{"spec": &spec}) != nil ||
			readObject(spec, map[string]any{"selector": &selector}) != nil ||
			!routedSelectorMatches(selector, r.matchLabels) {
			return "", nil, ErrPodProvenanceMismatch
		}
	}
	return version, owners, nil
}
