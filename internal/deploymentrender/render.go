// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package deploymentrender derives the only Pod template a pre-provisioned
// workload slot may write for a current declaration and approved plan.
package deploymentrender

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/distribution/reference"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const platform = "linux/amd64"

var (
	dnsLabel    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	labelPart   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$`)
	identifier  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	profileID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	sha256Value = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// ImageSource reads verified OCI metadata from an installation-pinned registry.
// It must establish manifest and config provenance, including index membership.
type ImageSource interface {
	ReadLaunchImage(ctx context.Context, reference, platform string) (registry.LaunchImage, error)
}

type Config struct {
	Key                    workloadfence.Key
	Object                 workloadfence.Object
	ComponentID            string
	ServiceAccountUID      string
	CarrierImage           string
	VaultAgentImage        string
	VaultAddress           string
	VaultTLSSecret         string
	VaultTLSCAFile         string // Base filename within the Injector's /vault/tls volume.
	RuntimeClassName       string
	ReadOnlyRootFilesystem bool
	DatabaseNetworkAccess  bool
	Labels                 map[string]string // Exact matchLabels of the installed Deployment selector.
	RunAsUser              int64
	RunAsGroup             int64
	ImageSource            ImageSource
	ManagedRoute           *routeledger.Scope
}

type Renderer struct{ config Config }

func New(cfg Config) (*Renderer, error) {
	if !identifier.MatchString(cfg.Object.UID) || cfg.ImageSource == nil {
		return nil, denied("invalid installed Deployment slot or runtime")
	}
	if err := ValidateSlot(cfg); err != nil {
		return nil, err
	}
	if cfg.ManagedRoute != nil {
		route := *cfg.ManagedRoute
		cfg.ManagedRoute = &route
	}
	cfg.Labels = maps.Clone(cfg.Labels)
	return &Renderer{config: cfg}, nil
}

// ValidateSlot checks the exact installation and rendering inputs that are
// available before the Deployment is created. New also requires its UID.
func ValidateSlot(cfg Config) error {
	address := cfg.Key.Address
	if !identifier.MatchString(cfg.Key.InstallationID) || !identifier.MatchString(cfg.Key.OwnerID) ||
		!identifier.MatchString(cfg.Key.TargetID) || !identifier.MatchString(address.ProjectID) ||
		!identifier.MatchString(address.EnvironmentID) || !dnsLabel.MatchString(address.AccountID) ||
		!dnsLabel.MatchString(address.ApplicationID) || cfg.Object.Namespace != address.AccountID ||
		!identifier.MatchString(cfg.Object.ClusterID) ||
		!identifier.MatchString(cfg.Object.NamespaceUID) || !dnsSubdomain(cfg.Object.Name) ||
		!dnsLabel.MatchString(cfg.ComponentID) || !identifier.MatchString(cfg.ServiceAccountUID) ||
		cfg.RunAsUser < 1 || cfg.RunAsUser > 1<<31-1 || cfg.RunAsGroup < 1 || cfg.RunAsGroup > 1<<31-1 ||
		(cfg.RuntimeClassName != "" && !dnsSubdomain(cfg.RuntimeClassName)) || !validLabels(cfg.Labels) {
		return denied("invalid installed Deployment slot or runtime")
	}
	if !validImageReference(cfg.CarrierImage) || (cfg.VaultAgentImage == "") != (cfg.VaultAddress == "") ||
		(cfg.VaultAgentImage != "" && (!validImageReference(cfg.VaultAgentImage) || !validVaultOrigin(cfg.VaultAddress))) {
		return denied("invalid installed launcher image, Vault Agent image or Vault address")
	}
	if (cfg.VaultTLSSecret == "") != (cfg.VaultTLSCAFile == "") ||
		(cfg.VaultTLSSecret != "" && (cfg.VaultAgentImage == "" || !dnsSubdomain(cfg.VaultTLSSecret) || !identifier.MatchString(cfg.VaultTLSCAFile))) {
		return denied("invalid installed Vault Agent TLS materials")
	}
	if route := cfg.ManagedRoute; route != nil && (!route.Valid() || route.InstallationID != cfg.Key.InstallationID || route.Address != address) {
		return denied("invalid installed managed route scope")
	}
	return nil
}

// Render selects the installed component from the authoritative GetTarget
// declaration. The authenticated caller supplies the immutable plan obtained
// from the workload plan owner for that exact target.
func (r *Renderer) Render(ctx context.Context, key workloadfence.Key, target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, error) {
	change, _, err := r.render(ctx, key, target, plan)
	return change, err
}

func (r *Renderer) render(ctx context.Context, key workloadfence.Key, target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) (workloadfence.WorkloadChange, registry.LaunchImage, error) {
	if r == nil || key != r.config.Key {
		return workloadfence.WorkloadChange{}, registry.LaunchImage{}, denied("rendering scope does not match the installed Deployment slot")
	}
	component, err := r.component(target, plan)
	if err != nil {
		return workloadfence.WorkloadChange{}, registry.LaunchImage{}, err
	}
	launch, err := r.resolveLaunch(ctx, component, plan)
	if err != nil {
		return workloadfence.WorkloadChange{}, registry.LaunchImage{}, err
	}
	if launch.digest != plan.LaunchPlanDigest {
		return workloadfence.WorkloadChange{}, registry.LaunchImage{}, denied("derived launch plan does not match the approved digest")
	}
	template, err := r.databaseNetworkTemplate(plan, launch.entries)
	if err != nil {
		return workloadfence.WorkloadChange{}, registry.LaunchImage{}, err
	}
	body, err := json.Marshal(template.template(component, plan, launch.image, launch.entries, launch.argv))
	if err != nil {
		return workloadfence.WorkloadChange{}, registry.LaunchImage{}, unavailable("cannot encode the approved Pod template")
	}
	replicas := component.GetReplicas()
	if component.GetSuspended() {
		replicas = 0
	}
	change, _, err := workloadfence.NormalizeChange(workloadfence.WorkloadChange{Replicas: replicas, Template: body})
	if err != nil {
		return workloadfence.WorkloadChange{}, registry.LaunchImage{}, unavailable("the approved Pod template exceeds the supported format")
	}
	return change, launch.image, nil
}

type resolvedLaunch struct {
	image   registry.LaunchImage
	entries []effectreadback.WorkloadRenderBinding
	argv    []string
	digest  string
}

func (r *Renderer) resolveLaunch(ctx context.Context, component *ioriv1.ComponentSpec, plan *effectreadback.WorkloadPlan) (resolvedLaunch, error) {
	if component.Kind != "web" && component.Kind != "worker" {
		return resolvedLaunch{}, denied("a Deployment slot requires a web or worker component")
	}
	if route := r.config.ManagedRoute; route != nil {
		if ref := component.GetRoute(); component.GetKind() != "web" || ref.GetId() != route.RouteID || ref.GetVersion() != route.RouteVersion {
			return resolvedLaunch{}, denied("the live web route does not match the installed managed route")
		}
	} else if component.Route != nil {
		return resolvedLaunch{}, denied("a managed route requires the two-slot traffic rollout profile")
	}
	if !validImageReference(component.Image) {
		return resolvedLaunch{}, denied("the declared image is not a fully qualified Kubernetes image reference")
	}
	entries, err := renderBindings(component.Bindings, plan)
	if err != nil {
		return resolvedLaunch{}, err
	}
	image, err := r.config.ImageSource.ReadLaunchImage(ctx, component.Image, platform)
	if err != nil || ctx.Err() != nil || image.Reference != component.Image || image.Platform != platform {
		return resolvedLaunch{}, unavailable("verified OCI launch metadata is unavailable")
	}
	argv, err := registry.ResolveOCIArgv(image.Config, image.ConfigDigest, component.Command, component.Args)
	if err != nil {
		return resolvedLaunch{}, unavailable("the approved OCI image cannot resolve a valid launcher argv")
	}
	var launchDigest string
	switch direct := plan.DirectDelivery; {
	case direct == nil:
		launchDigest, err = LaunchPlanDigest(image, r.config.CarrierImage, entries, argv)
	case direct.FederationTokenAudience == "":
		launchDigest, err = DirectLaunchPlanDigest(image, r.config.CarrierImage, entries, argv)
	default:
		launchDigest, err = FederatedLaunchPlanDigest(image, r.config.CarrierImage, entries, argv, *direct, plan.VaultAudience)
	}
	if err != nil {
		return resolvedLaunch{}, denied("derived launch plan does not match the approved digest")
	}
	return resolvedLaunch{image: image, entries: entries, argv: argv, digest: launchDigest}, nil
}

func (r *Renderer) component(target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) (*ioriv1.ComponentSpec, error) {
	scope, err := r.activeScope(target)
	if err != nil {
		return nil, err
	}
	expectedTarget := store.FenceTarget{Kind: "workloads", TargetID: r.config.Key.TargetID}
	if plan == nil || plan.Scope != scope || plan.Target != expectedTarget || plan.ComponentID != r.config.ComponentID ||
		plan.ClusterID != r.config.Object.ClusterID || plan.NamespaceUID != r.config.Object.NamespaceUID ||
		plan.ServiceAccountUID != r.config.ServiceAccountUID || !profileID.MatchString(plan.ProfileID) ||
		!validAudience(plan.VaultAudience) || !sha256Value.MatchString(plan.ProfileDigest) || !r.validDeliveryProfile(plan) {
		return nil, denied("approved plan does not match the slot, ServiceAccount or Vault profile")
	}
	return r.declaredComponent(target.GetCurrent())
}

func (r *Renderer) activeScope(target *ioriv1.ControllerTarget) (statusevidence.Scope, error) {
	address := r.config.Key.Address
	summary, snapshot := target.GetTarget(), target.GetCurrent()
	got := summary.GetAddress()
	if summary.GetMode() != "active" || target.GetPlanState() != "usable" || summary.GetGeneration() < 1 ||
		snapshot.GetRevision() < 1 || summary.GetRevision() != snapshot.GetRevision() ||
		got.GetAccountId() != address.AccountID || got.GetProjectId() != address.ProjectID ||
		got.GetApplicationId() != address.ApplicationID || got.GetEnvironmentId() != address.EnvironmentID {
		return statusevidence.Scope{}, denied("GetTarget does not identify the active revision of this Deployment slot")
	}
	targets := make([]store.FenceTarget, 0, len(target.GetProtectedTargets()))
	for _, item := range target.GetProtectedTargets() {
		targets = append(targets, store.FenceTarget{Kind: item.GetKind(), TargetID: item.GetTargetId()})
	}
	targets, digest, ok := store.CanonicalFenceTargets(targets)
	expectedTarget := store.FenceTarget{Kind: "workloads", TargetID: r.config.Key.TargetID}
	if !ok || digest != target.GetProtectedTargetsDigest() || !slices.Contains(targets, expectedTarget) {
		return statusevidence.Scope{}, denied("the protected inventory does not contain this Deployment slot")
	}
	if route := r.config.ManagedRoute; route != nil {
		if !slices.Contains(targets, store.FenceTarget{Kind: "routes", TargetID: route.TargetID}) {
			return statusevidence.Scope{}, denied("the protected inventory does not contain the installed managed route")
		}
		for _, retired := range target.GetRouteRetirements() {
			if ref := retired.GetRef(); ref.GetId() == route.RouteID && ref.GetVersion() == route.RouteVersion {
				return statusevidence.Scope{}, denied("the installed managed route has an open retirement")
			}
		}
	}
	return statusevidence.Scope{Address: address, AssignmentGeneration: summary.GetGeneration(),
		SpecRevision: snapshot.GetRevision(), ProtectedTargetsDigest: digest}, nil
}

func (r *Renderer) declaredComponent(snapshot *ioriv1.SpecSnapshot) (*ioriv1.ComponentSpec, error) {
	normalized, err := spec.NormalizeV1(snapshot.GetSpec(), snapshot.GetNormalizationVersion())
	if err != nil || normalized.Digest != snapshot.GetSpecDigest() {
		return nil, denied("GetTarget declaration does not match its saved specification digest")
	}
	for _, component := range normalized.Spec.Components {
		if component.ComponentId == r.config.ComponentID {
			return component, nil
		}
	}
	return nil, denied("the active declaration has no component for this Deployment slot")
}

func (r *Renderer) validDeliveryProfile(plan *effectreadback.WorkloadPlan) bool {
	direct := plan.DirectDelivery
	if direct == nil {
		return r.config.VaultAgentImage != "" && validVaultPath(plan.VaultAuthMount, 255) &&
			plan.VaultAuthMount != "auth" && identifier.MatchString(plan.VaultRole)
	}
	return r.config.ReadOnlyRootFilesystem && r.config.RuntimeClassName != "" && plan.Bindings != nil && plan.Render != nil &&
		plan.VaultAuthMount == "" && plan.VaultRole == "" && workloaddelivery.ValidConfigMapName(direct.ConfigMap) &&
		workloaddelivery.ValidMaterialDigest(direct.MaterialDigest) && direct.SubjectTokenAudience != plan.VaultAudience &&
		workloaddelivery.ValidSubjectTokenAudience(direct.SubjectTokenAudience) && workloaddelivery.ValidSubjectTokenAudience(plan.VaultAudience) &&
		(direct.FederationTokenAudience == "" ||
			workloaddelivery.ValidFederatedAudiences(direct.SubjectTokenAudience, direct.FederationTokenAudience, plan.VaultAudience))
}

func denied(reason string) error { return fmt.Errorf("%s: %w", reason, workloadfence.ErrDenied) }
func unavailable(reason string) error {
	return fmt.Errorf("%s: %w", reason, workloadfence.ErrUnavailable)
}

func dnsSubdomain(name string) bool {
	if len(name) > 253 {
		return false
	}
	for part := range strings.SplitSeq(name, ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	return true
}

func validLabels(labels map[string]string) bool {
	if len(labels) == 0 {
		return false
	}
	for key, value := range labels {
		prefix, name, hasPrefix := strings.Cut(key, "/")
		if !hasPrefix {
			name = prefix
		}
		if (hasPrefix && !dnsSubdomain(prefix)) || !labelPart.MatchString(name) ||
			key == "pod-template-hash" || (value != "" && !labelPart.MatchString(value)) {
			return false
		}
	}
	return true
}

func validVaultOrigin(value string) bool {
	origin, err := url.Parse(value)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawPath != "" || origin.ForceQuery || origin.RawQuery != "" ||
		origin.Fragment != "" || origin.String() != value {
		return false
	}
	if port := origin.Port(); port != "" {
		number, err := strconv.Atoi(port)
		return err == nil && number >= 1 && number <= 65535
	}
	return !strings.HasSuffix(origin.Host, ":")
}

func validAudience(value string) bool {
	return value != "" && len(value) <= 512 && value == strings.TrimSpace(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

func validImageReference(value string) bool {
	if _, err := spec.ParseImage(value); err != nil {
		return false
	}
	canonical, err := reference.ParseNormalizedNamed(value)
	return err == nil && canonical.String() == value
}
