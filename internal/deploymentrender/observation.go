// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ApprovedLaunch is the launch shape independently derived from the active
// Iori revision, sealed workload plan and pinned OCI metadata on this slot.
type ApprovedLaunch struct {
	expected                      launchPod
	direct                        *launchadmission.DirectApproval
	namespace, carrier            string
	deploymentName, deploymentUID string
	deploymentTemplate            json.RawMessage
	selectorLabels                map[string]string
	repository, manifest, config  string
}

func (r *Renderer) RenderApprovedLaunch(ctx context.Context, key workloadfence.Key, target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) (*ApprovedLaunch, error) {
	if r == nil || !r.config.ReadOnlyRootFilesystem || r.config.RuntimeClassName == "" {
		return nil, denied("launch observation requires the protected read-only runtime class")
	}
	change, launch, err := r.RenderBaselineLaunch(ctx, key, target, plan)
	if err == nil && change.Replicas == 0 {
		return nil, denied("the ordinary workload is suspended")
	}
	return launch, err
}

// RenderBaselineLaunch returns the sealed Deployment template and the
// corresponding persisted Pod verifier from the same registry resolution.
func (r *Renderer) RenderBaselineLaunch(ctx context.Context, key workloadfence.Key, target *ioriv1.ControllerTarget,
	plan *effectreadback.WorkloadPlan,
) (workloadfence.WorkloadChange, *ApprovedLaunch, error) {
	change, image, err := r.render(ctx, key, target, plan)
	if err != nil {
		return workloadfence.WorkloadChange{}, nil, err
	}
	launch, err := newApprovedPod(r.podTemplateConfig(), change.Template, plan, image)
	if err != nil {
		return workloadfence.WorkloadChange{}, nil, unavailable("could not read the approved launch shape")
	}
	launch.deploymentName, launch.deploymentUID = r.config.Object.Name, r.config.Object.UID
	launch.deploymentTemplate = bytes.Clone(change.Template)
	return change, launch, nil
}

// DirectDeploymentApproval returns the approved Pod-shape inputs and the
// corresponding Deployment template before Pod admission adds delivery.
func (a *ApprovedLaunch) DirectDeploymentApproval() (*launchadmission.DirectApproval, json.RawMessage) {
	if a == nil || a.deploymentUID == "" || a.direct == nil || a.direct.Job != nil {
		return nil, nil
	}
	approval := *a.direct
	approval.ApplicationArgs = slices.Clone(approval.ApplicationArgs)
	return &approval, bytes.Clone(a.deploymentTemplate)
}

func newApprovedPod(cfg podTemplateConfig, template json.RawMessage, plan *effectreadback.WorkloadPlan, image registry.LaunchImage) (*ApprovedLaunch, error) {
	repository, _, _ := strings.Cut(image.Reference, "@")
	launch := &ApprovedLaunch{namespace: cfg.namespace, carrier: cfg.carrierImage,
		selectorLabels: maps.Clone(cfg.labels),
		repository:     repository, manifest: image.ManifestDigest, config: image.ConfigDigest}
	if err := json.Unmarshal(template, &launch.expected); err != nil {
		return nil, err
	}
	direct := plan.DirectDelivery
	if direct == nil || len(launch.expected.Spec.Containers) != 1 {
		return nil, errors.New("approved direct launch requires one application container and sealed delivery")
	}
	app := launch.expected.Spec.Containers[0]
	annotations := launch.expected.Metadata.Annotations
	launch.direct = &launchadmission.DirectApproval{
		Namespace: launch.namespace, ServiceAccount: launch.expected.Spec.ServiceAccount,
		ProfileID: plan.ProfileID, ProfileDigest: plan.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest,
		AssignmentGeneration: annotations[GenerationAnnotation], Revision: annotations[RevisionAnnotation],
		ConfigMap: direct.ConfigMap, MaterialDigest: direct.MaterialDigest, SubjectTokenAudience: direct.SubjectTokenAudience,
		FederationTokenAudience: direct.FederationTokenAudience, VaultAudience: plan.VaultAudience,
		ApplicationImage: app.Image, ApplicationArgs: app.Args,
		RuntimeClassName: cfg.runtimeClass, RunAsUser: cfg.runAsUser, RunAsGroup: cfg.runAsGroup,
		DatabaseNetworkLabel: launch.expected.Metadata.Labels[workloaddelivery.DatabaseNetworkLabel],
	}
	return launch, nil
}

// OCI returns only the immutable platform descriptor used to render the Pod.
func (a *ApprovedLaunch) OCI() (repository, manifest, config string) {
	if a == nil {
		return "", "", ""
	}
	return a.repository, a.manifest, a.config
}

// ConfigVerifier corroborates containerd's status.image against the selected
// platform manifest. The caller must also verify the full status.imageID.
// Each observation resolves its own carrier at most once. Never consult a
// repository or use a descriptor supplied by the observed Pod.
func (r *Renderer) ConfigVerifier(ctx context.Context, a *ApprovedLaunch) func(string, string) bool {
	carrierConfig := sync.OnceValue(func() string {
		image, err := r.config.ImageSource.ReadLaunchImage(ctx, a.carrier, platform)
		if err != nil || ctx.Err() != nil || image.Reference != a.carrier || image.Platform != platform ||
			!strings.HasSuffix(a.carrier, "@"+image.ManifestDigest) || !sha256Value.MatchString(image.ManifestDigest) ||
			image.ConfigDigest == image.ManifestDigest || len(image.Config) == 0 ||
			fmt.Sprintf("sha256:%x", sha256.Sum256(image.Config)) != image.ConfigDigest {
			return ""
		}
		return image.ConfigDigest
	})
	return func(reference, digest string) bool {
		if a == nil || r == nil || ctx.Err() != nil || !sha256Value.MatchString(digest) {
			return false
		}
		if reference == a.repository+"@"+a.manifest {
			return digest == a.config && digest != a.manifest
		}
		return reference != "" && reference == a.carrier && a.carrier == r.config.CarrierImage &&
			r.config.ImageSource != nil && digest == carrierConfig()
	}
}

func (a *ApprovedLaunch) IsDeployment(name, uid string) bool {
	return a != nil && uid != "" && a.deploymentName == name && a.deploymentUID == uid
}

// SelectorLabels returns the exact installed Deployment matchLabels.
func (a *ApprovedLaunch) SelectorLabels() map[string]string {
	if a == nil {
		return nil
	}
	return maps.Clone(a.selectorLabels)
}

// VerifyPod is called on the persisted Pod from the trusted Kubernetes API,
// after matching its UID and structural admission audit record. No raw Pod
// data, private Vault locators or arguments are returned.
func (a *ApprovedLaunch) VerifyPod(raw json.RawMessage) error {
	_, err := a.verifyPod(raw)
	return err
}

func (a *ApprovedLaunch) verifyPod(raw json.RawMessage) (launchPod, error) {
	if a == nil || a.repository == "" {
		return launchPod{}, denied("persisted Pod does not match the installed launch profile")
	}
	if err := launchadmission.CheckFinalPod(raw, a.namespace, a.carrier, a.direct); err != nil {
		return launchPod{}, denied("persisted Pod does not match the installed launch profile")
	}
	var actual launchPod
	if json.Unmarshal(raw, &actual) != nil || !a.expected.matches(actual) {
		return launchPod{}, denied("persisted Pod launch differs from the approved workload plan")
	}
	return actual, nil
}

type launchPod struct {
	Metadata struct {
		Annotations map[string]string `json:"annotations"`
		Labels      map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		ServiceAccount string            `json:"serviceAccountName"`
		RuntimeClass   string            `json:"runtimeClassName"`
		Automount      *bool             `json:"automountServiceAccountToken"`
		EnableLinks    *bool             `json:"enableServiceLinks"`
		HostNetwork    bool              `json:"hostNetwork"`
		NodeSelector   map[string]string `json:"nodeSelector"`
		Security       map[string]any    `json:"securityContext"`
		Containers     []launchContainer `json:"containers"`
	} `json:"spec"`
}

type launchContainer struct {
	Name, Image, WorkingDir, RestartPolicy string
	Command, Args                          []string
	Environment                            []json.RawMessage `json:"env"`
	EnvironmentFrom                        []json.RawMessage `json:"envFrom"`
	VolumeMounts                           []json.RawMessage
	RestartRules                           []json.RawMessage `json:"restartPolicyRules"`
	Stdin, StdinOnce, TTY                  bool
	Lifecycle                              *json.RawMessage
	Security                               map[string]any `json:"securityContext"`
	Ports                                  []map[string]any
	ReadinessProbe                         map[string]any
	StartupProbe                           *json.RawMessage
	LivenessProbe                          *json.RawMessage
}

func (p launchPod) matches(observed launchPod) bool {
	if len(p.Spec.Containers) != 1 {
		return false
	}
	seen, ok := observed.admittedShape(p.observationKeys())
	return ok && reflect.DeepEqual(p.observationShape(p.Metadata.Annotations, p.Spec.NodeSelector), seen)
}

type launchObservationKeys struct {
	Annotations  []string `json:"annotations"`
	NodeSelector []string `json:"nodeSelector"`
}

func (p launchPod) observationKeys() launchObservationKeys {
	return launchObservationKeys{
		Annotations: slices.Sorted(maps.Keys(p.Metadata.Annotations)), NodeSelector: slices.Sorted(maps.Keys(p.Spec.NodeSelector)),
	}
}

// Only fields compared by persisted launch verification belong here. The Pod
// metadata, delivery volumes and installer are checked by CheckFinalPod.
type launchObservationShape struct {
	ServiceAccount, RuntimeClass string
	Security                     map[string]any
	Annotations, NodeSelector    map[string]string
	Container                    launchContainerObservationShape
}

type launchContainerObservationShape struct {
	Name, Image    string
	Command, Args  []string
	Security       map[string]any
	Ports          []map[string]any
	ReadinessProbe map[string]any
}

func (p launchPod) observationShape(annotations, nodeSelector map[string]string) launchObservationShape {
	app := p.Spec.Containers[0]
	if len(annotations) == 0 {
		annotations = nil
	}
	if len(nodeSelector) == 0 {
		nodeSelector = nil
	}
	return launchObservationShape{
		ServiceAccount: p.Spec.ServiceAccount, RuntimeClass: p.Spec.RuntimeClass, Security: p.Spec.Security,
		Annotations: annotations, NodeSelector: nodeSelector,
		Container: launchContainerObservationShape{
			Name: app.Name, Image: app.Image, Command: slices.Concat(app.Command), Args: slices.Concat(app.Args),
			Security: app.Security, Ports: app.Ports, ReadinessProbe: app.ReadinessProbe,
		},
	}
}

func (p launchPod) admittedShape(keys launchObservationKeys) (launchObservationShape, bool) {
	spec := p.Spec
	if spec.HostNetwork || spec.Automount == nil || *spec.Automount || spec.EnableLinks == nil || *spec.EnableLinks ||
		len(spec.Containers) != 1 || !spec.Containers[0].admittedShape() {
		return launchObservationShape{}, false
	}
	// RuntimeClass admission can add scheduling constraints. The persisted
	// selector must still contain each approved platform constraint.
	nodeSelector := make(map[string]string, len(keys.NodeSelector))
	for _, label := range keys.NodeSelector {
		nodeSelector[label] = spec.NodeSelector[label]
	}
	annotations := make(map[string]string, len(keys.Annotations))
	for _, key := range keys.Annotations {
		value, exists := p.Metadata.Annotations[key]
		if !exists {
			return launchObservationShape{}, false
		}
		annotations[key] = value
	}
	for key := range p.Metadata.Annotations {
		if strings.HasPrefix(key, vaultPrefix) {
			return launchObservationShape{}, false
		}
	}
	shape := p.observationShape(annotations, nodeSelector)
	probe := maps.Clone(shape.Container.ReadinessProbe)
	// The API defaults this field on a rendered HTTP readiness probe.
	if probe["successThreshold"] == float64(1) {
		delete(probe, "successThreshold")
	}
	shape.Container.ReadinessProbe = probe
	return shape, true
}

func (c launchContainer) admittedShape() bool {
	return c.WorkingDir == "" && c.RestartPolicy == "" && len(c.Environment) == 0 && len(c.EnvironmentFrom) == 0 &&
		!c.Stdin && !c.StdinOnce && !c.TTY && len(c.VolumeMounts) == 2 && len(c.RestartRules) == 0 &&
		c.Lifecycle == nil && c.LivenessProbe == nil && c.StartupProbe == nil
}
