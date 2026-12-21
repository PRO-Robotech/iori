// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// OrdinaryDeploymentProof carries the trusted rendering of a route-free
// Deployment and the verifier of the corresponding post-admission Pod.
type OrdinaryDeploymentProof struct {
	RenderedTemplate json.RawMessage
	// TemplateSHA256 permits the independent observer to compare the live
	// template without receiving the application's command or arguments.
	TemplateSHA256      [sha256.Size]byte
	VerifyPod           func(json.RawMessage) error
	VerifyImageConfig   func(reference, digest string) bool
	AllowUnprobedWorker bool
	// ReportStep receives fixed diagnostic labels for the ordinary read.
	ReportStep func(string)
}

func (proof *OrdinaryDeploymentProof) reportStep(step string) {
	if proof != nil && proof.ReportStep != nil {
		proof.ReportStep(step)
	}
}

// Matches checks the entire installed binding before requesting an observation.
func (r *RoutedDeploymentReader) Matches(clusterID, namespace string, namespaceUID UID,
	deployment DeploymentProvenancePin, labels map[string]string,
) bool {
	return r != nil && r.provenance != nil && r.provenance.deployment != nil &&
		r.clusterID == clusterID && r.provenance.namespace == namespace && r.provenance.namespaceUID == namespaceUID &&
		*r.provenance.deployment == deployment && maps.Equal(r.provenance.matchLabels, labels)
}

// BindOrdinaryDeployment uses the pinned read-only client for standalone observation.
func (r *ProfileIdentityReader) BindOrdinaryDeployment(key workloadfence.Key, object workloadfence.Object,
	serviceAccountUID UID,
) (*RoutedDeploymentReader, error) {
	return r.bindOrdinaryDeployment(key, object, serviceAccountUID, nil)
}

// BindObservedDeployment uses the active fence's independently checked native
// UIDs and obtains Node identities from the supplied observer.
func (r *ProfileIdentityReader) BindObservedDeployment(key workloadfence.Key, object workloadfence.Object,
	serviceAccountUID UID, node func(context.Context, string) (UID, error),
) (*RoutedDeploymentReader, error) {
	if node == nil {
		return nil, ErrInvalidConfig
	}
	return r.bindOrdinaryDeployment(key, object, serviceAccountUID, node)
}

func (r *ProfileIdentityReader) bindOrdinaryDeployment(key workloadfence.Key, object workloadfence.Object,
	serviceAccountUID UID, node func(context.Context, string) (UID, error),
) (*RoutedDeploymentReader, error) {
	address := key.Address
	if r == nil || r.http == nil || object.ClusterID != r.clusterID || object.Namespace != address.AccountID ||
		object.Name != address.EnvironmentID || !ids.IsValid(address.AccountID, "acc") ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		!jwsv1.ValidID(object.NamespaceUID) {
		return nil, ErrInvalidConfig
	}
	pin := DeploymentProvenancePin{Name: object.Name, UID: UID(object.UID), ServiceAccountName: address.ApplicationID,
		ServiceAccountUID: serviceAccountUID}
	if !pin.valid() {
		return nil, ErrInvalidConfig
	}
	labels := map[string]string{installationWorkloadEnvironmentLabel: object.Name}
	selector, ok := equalitySelector(labels)
	if !ok {
		return nil, ErrInvalidConfig
	}
	provenance := &PodProvenanceReader{deployment: &pin, namespacedReader: namespacedReader{
		origin: r.origin, http: r.http, namespace: object.Namespace, namespaceUID: UID(object.NamespaceUID),
		matchLabels: labels, credentials: r.credentials, timeout: r.timeout,
	}}
	return &RoutedDeploymentReader{
		provenance: provenance, clusterID: r.clusterID, containerName: "app", selector: selector, observedNode: node,
	}, nil
}

// ListCandidatePods finds persisted Pods whose admission receipts may select
// an approved plan. Observe must independently verify the complete cohort.
func (r *RoutedDeploymentReader) ListCandidatePods(ctx context.Context) (Snapshot, error) {
	if r == nil || r.provenance == nil {
		return Snapshot{}, ErrInvalidConfig
	}
	reader := r.podCollectionReader()
	return reader.List(ctx)
}

// ProvePodCollectionUnchanged uses the same Kubernetes origin, credential and
// selection as Observe. Call only with LIST versions from a monotonic API.
func (r *RoutedDeploymentReader) ProvePodCollectionUnchanged(ctx context.Context, from, through ResourceVersion) error {
	if r == nil || r.provenance == nil {
		return ErrInvalidConfig
	}
	reader := r.podCollectionReader()
	return reader.ProvePodCollectionUnchanged(ctx, from, through)
}

func (r *RoutedDeploymentReader) podCollectionReader() Reader {
	scope := r.provenance
	endpoint := scope.origin
	endpoint.Path = scope.coreNamespacePath() + "/pods"
	return Reader{endpoint: endpoint, http: scope.http, matchLabels: scope.matchLabels, namespace: scope.namespace,
		selector: r.selector, credentials: scope.credentials, timeout: scope.timeout}
}

// OrdinaryTemplateDigest binds the complete Deployment template using the
// exact same API default normalization as direct observation. Keep JSON
// numbers lexically distinct as in normalizedOrdinaryTemplate.
func OrdinaryTemplateDigest(raw json.RawMessage) ([sha256.Size]byte, error) {
	if !validWorkloadFenceTemplate(raw) {
		return [sha256.Size]byte{}, ErrInvalidConfig
	}
	fields, err := normalizedOrdinaryTemplate(raw)
	if err != nil {
		return [sha256.Size]byte{}, ErrInvalidConfig
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return [sha256.Size]byte{}, ErrInvalidConfig
	}
	return sha256.Sum256(data), nil
}

func (proof *OrdinaryDeploymentProof) validTemplate() bool {
	if proof.TemplateSHA256 != ([sha256.Size]byte{}) {
		return len(proof.RenderedTemplate) == 0
	}
	return validWorkloadFenceTemplate(proof.RenderedTemplate)
}

func (proof *OrdinaryDeploymentProof) matchesTemplate(observed json.RawMessage) bool {
	if proof.TemplateSHA256 == ([sha256.Size]byte{}) {
		return matchesOrdinaryTemplate(observed, proof.RenderedTemplate)
	}
	digest, err := OrdinaryTemplateDigest(observed)
	return err == nil && len(proof.RenderedTemplate) == 0 && digest == proof.TemplateSHA256
}

func matchesOrdinaryTemplate(observed, rendered json.RawMessage) bool {
	actual, err := normalizedOrdinaryTemplate(observed)
	if err != nil {
		return false
	}
	sealed, err := normalizedOrdinaryTemplate(rendered)
	return err == nil && reflect.DeepEqual(actual, sealed)
}

// Ignore only the defaults known to be introduced on a Kubernetes Deployment
// PodTemplateSpec. Other API or admission mutations must be approved explicitly.
func normalizedOrdinaryTemplate(raw json.RawMessage) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var template map[string]any
	if err := decoder.Decode(&template); err != nil {
		return nil, err
	}
	metadata, _ := template["metadata"].(map[string]any)
	if metadata["creationTimestamp"] == nil {
		delete(metadata, "creationTimestamp")
	}
	pod, _ := template["spec"].(map[string]any)
	if account, valid := pod["serviceAccountName"].(string); valid && pod["serviceAccount"] == account {
		delete(pod, "serviceAccount")
	}
	dropOrdinaryDefaults(pod, map[string]any{
		"dnsPolicy": "ClusterFirst", "restartPolicy": "Always", "schedulerName": "default-scheduler",
		"terminationGracePeriodSeconds": json.Number("30"),
	})
	for _, key := range []string{"containers", "initContainers"} {
		containers, _ := pod[key].([]any)
		for _, item := range containers {
			container, _ := item.(map[string]any)
			dropOrdinaryDefaults(container, map[string]any{
				"imagePullPolicy": "IfNotPresent", "resources": map[string]any{},
				"terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File",
			})
			probe, _ := container["readinessProbe"].(map[string]any)
			dropOrdinaryDefaults(probe, map[string]any{"successThreshold": json.Number("1")})
		}
	}
	volumes, _ := pod["volumes"].([]any)
	for _, item := range volumes {
		volume, _ := item.(map[string]any)
		projected, _ := volume["projected"].(map[string]any)
		dropOrdinaryDefaults(projected, map[string]any{"defaultMode": json.Number("420")})
	}
	return template, nil
}

func dropOrdinaryDefaults(fields, defaults map[string]any) {
	for key, value := range defaults {
		if reflect.DeepEqual(fields[key], value) {
			delete(fields, key)
		}
	}
}

func (proof OrdinaryDeploymentProof) verifyPod(raw json.RawMessage) (string, error) {
	// PodList items can elide TypeMeta. The enclosing typed LIST and pod.decode
	// already established the type and checked any explicit type fields.
	fields := map[string]json.RawMessage{"kind": json.RawMessage(`"Pod"`), "apiVersion": json.RawMessage(`"v1"`)}
	if err := readMembers(raw, func(key string, value json.RawMessage) error {
		if key != "kind" && key != "apiVersion" {
			// readMembers reuses its decode buffer for the next field.
			fields[key] = bytes.Clone(value)
		}
		return nil
	}); err != nil {
		return "", err
	}
	pod, err := json.Marshal(fields)
	if err != nil {
		return "", ErrInvalidResponse
	}
	digest, err := podshape.Persisted(pod)
	if err != nil || proof.VerifyPod(pod) != nil {
		return "", ErrPodShapeMismatch
	}
	return digest, nil
}

func (r *RoutedDeploymentReader) readOrdinaryNodes(ctx context.Context, credential string, pods []RoutedDeploymentPod) error {
	lookup := r.observedNode
	if lookup == nil {
		scope := r.provenance
		lookup = func(ctx context.Context, name string) (UID, error) {
			return readNodeUID(ctx, scope.http, scope.origin, credential, name)
		}
	}
	nodes := make(map[string]UID)
	for i := range pods {
		pod := &pods[i]
		uid, seen := nodes[pod.NodeName]
		if !seen {
			if !dnsSubdomain(pod.NodeName) {
				return ErrInvalidResponse
			}
			var err error
			uid, err = lookup(ctx, pod.NodeName)
			if err != nil {
				return err
			}
			if !visibleASCII(string(uid), 512) {
				return ErrInvalidResponse
			}
			nodes[pod.NodeName] = uid
		}
		pod.NodeUID = uid
	}
	return nil
}

// VerifyPod checks the probe declaration against the sealed plan. A worker
// that omitted its probe uses the kubelet's regular Running and Ready
// semantics. Both forms still require successful sealed init attempts.
// The immutable manifest reference in imageID is mandatory on both CRI
// variants. Only a sealed ordinary workload can corroborate a config digest
// in the separate image field using its installation-pinned OCI descriptors.
func matchesRuntimeImage(status ContainerStatus, reference string, proof *OrdinaryDeploymentProof) bool {
	if reference == "" || strings.TrimPrefix(status.ImageID, "docker-pullable://") != reference {
		return false
	}
	return status.Image == reference || (proof != nil && proof.VerifyImageConfig != nil &&
		status.Image != "" && proof.VerifyImageConfig(reference, status.Image))
}

// containerd can report the first local repo digest for identical content
// pulled from two different application repositories. Only the main container
// of a verified, sealed ordinary Pod may use this evidence. The Pod spec and
// approval still name the exact requested repository. No lookup, permission or
// subsequent action can be derived from the name returned in status.
func matchesApplicationRuntimeImage(status ContainerStatus, reference string, proof *OrdinaryDeploymentProof) bool {
	if strings.TrimPrefix(status.ImageID, "docker-pullable://") == reference {
		return matchesRuntimeImage(status, reference, proof)
	}
	if proof == nil || proof.VerifyImageConfig == nil || !strings.HasPrefix(status.ContainerID, "containerd://") ||
		!strings.HasPrefix(status.Image, "sha256:") {
		return false
	}
	want, err := spec.ParseImage(reference)
	if err != nil || !registry.IsCanonicalApplicationRepository(want.Repository) {
		return false
	}
	seen, err := spec.ParseImage(status.ImageID)
	return err == nil && seen.Registry == want.Registry && seen.Digest == want.Digest &&
		registry.IsCanonicalApplicationRepository(seen.Repository) && proof.VerifyImageConfig(reference, status.Image)
}

func ordinaryPodReady(raw json.RawMessage, pod Pod, app ContainerStatus, proof *OrdinaryDeploymentProof) bool {
	var persisted struct {
		Spec struct {
			RestartPolicy  string
			InitContainers []routedContainer
			Containers     []struct {
				ReadinessProbe *struct {
					HTTPGet *struct {
						Path, Scheme string
						Port         int32
					}
				}
			}
		}
	}
	if json.Unmarshal(raw, &persisted) != nil || len(persisted.Spec.Containers) != 1 ||
		(persisted.Spec.RestartPolicy != "" && persisted.Spec.RestartPolicy != "Always") ||
		len(pod.ContainerStatuses) != 1 || len(persisted.Spec.InitContainers) == 0 ||
		len(persisted.Spec.InitContainers) != len(pod.InitContainerStatuses) ||
		!validOrdinaryContainerID(app.ContainerID) {
		return false
	}
	readiness := persisted.Spec.Containers[0].ReadinessProbe
	if readiness == nil && !proof.AllowUnprobedWorker {
		return false
	}
	if readiness != nil {
		probe := readiness.HTTPGet
		if probe == nil || !strings.HasPrefix(probe.Path, "/") || probe.Port < 1 || probe.Port > 65535 || probe.Scheme != "HTTP" {
			return false
		}
	}
	for _, init := range persisted.Spec.InitContainers {
		index := slices.IndexFunc(pod.InitContainerStatuses, func(status ContainerStatus) bool { return status.Name == init.Name })
		if index == -1 || !ordinaryInitSucceeded(init, pod.InitContainerStatuses[index], app, proof) {
			return false
		}
	}
	return true
}

func ordinaryInitSucceeded(init routedContainer, status, app ContainerStatus, proof *OrdinaryDeploymentProof) bool {
	if _, err := spec.ParseImage(init.Image); err != nil || !matchesRuntimeImage(status, init.Image, proof) ||
		status.State != ContainerTerminated || !validOrdinaryContainerID(status.ContainerID) || status.ContainerID == app.ContainerID {
		return false
	}
	exit := status.Termination
	return exit != nil && exit.ExitCode != nil && *exit.ExitCode == 0 && exit.ContainerID == status.ContainerID &&
		exit.StartedAt != nil && !exit.StartedAt.IsZero() && exit.FinishedAt != nil &&
		!exit.FinishedAt.Before(*exit.StartedAt) && !app.RunningSince.Before(*exit.FinishedAt)
}

func validOrdinaryContainerID(value string) bool {
	scheme, opaque, found := strings.Cut(value, "://")
	return found && nameform.OK(scheme) && visibleASCII(opaque, 512)
}
