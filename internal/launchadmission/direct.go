// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	profileAnnotationPrefix = "iori.pro-robotech.io/"
	ProfileAnnotation       = profileAnnotationPrefix + "profile-id"
	ProfileDigestAnnotation = profileAnnotationPrefix + "profile-digest"
	LaunchPlanAnnotation    = profileAnnotationPrefix + "launch-plan-digest"
	GenerationAnnotation    = profileAnnotationPrefix + "assignment-generation"
	RevisionAnnotation      = profileAnnotationPrefix + "spec-revision"
)

var directAnnotations = [...]string{
	workloaddelivery.ModeAnnotation,
	workloaddelivery.ConfigMapAnnotation,
	workloaddelivery.MaterialDigestAnnotation,
	workloaddelivery.SubjectAudienceAnnotation,
	workloaddelivery.FederationAudienceAnnotation,
	workloaddelivery.DurableJobPrepareAnnotation,
}

// DirectApproval is installed from an independently approved workload plan.
// ApplicationArgs are the exact Kubernetes Pod arguments for the approved app.
type DirectApproval struct {
	Namespace               string   `json:"namespace"`
	ServiceAccount          string   `json:"serviceAccount"`
	ProfileID               string   `json:"profileId"`
	ProfileDigest           string   `json:"profileDigest"`
	LaunchPlanDigest        string   `json:"launchPlanDigest"`
	AssignmentGeneration    string   `json:"assignmentGeneration"`
	Revision                string   `json:"revision"`
	ConfigMap               string   `json:"configMap"`
	MaterialDigest          string   `json:"materialDigest"`
	SubjectTokenAudience    string   `json:"subjectTokenAudience"`
	FederationTokenAudience string   `json:"federationTokenAudience,omitempty"`
	VaultAudience           string   `json:"vaultAudience,omitempty"`
	ApplicationImage        string   `json:"applicationImage"`
	ApplicationArgs         []string `json:"applicationArgs"`
	RuntimeClassName        string   `json:"runtimeClassName"`
	RunAsUser               int64    `json:"runAsUser"`
	RunAsGroup              int64    `json:"runAsGroup"`

	Job *DirectJobApproval `json:"job,omitempty"`
}

type directWorkloadKey struct {
	namespace, serviceAccount string
}

type directProfileKey struct {
	workload  directWorkloadKey
	profileID string
}

type directPlanKey struct {
	profileDigest, launchPlanDigest, assignmentGeneration, revision string
}

func (a DirectApproval) profileKey() directProfileKey {
	return directProfileKey{directWorkloadKey{a.Namespace, a.ServiceAccount}, a.ProfileID}
}

func (a DirectApproval) planKey() directPlanKey {
	return directPlanKey{a.ProfileDigest, a.LaunchPlanDigest, a.AssignmentGeneration, a.Revision}
}

func (a DirectApproval) valid() bool {
	return namespaceName.MatchString(a.Namespace) && jwsv1.ValidApplicationID(a.ServiceAccount) &&
		jwsv1.ValidID(a.ProfileID) && workloaddelivery.ValidMaterialDigest(a.ProfileDigest) &&
		workloaddelivery.ValidMaterialDigest(a.LaunchPlanDigest) && positiveDecimal(a.AssignmentGeneration) &&
		positiveDecimal(a.Revision) && workloaddelivery.ValidConfigMapName(a.ConfigMap) &&
		workloaddelivery.ValidMaterialDigest(a.MaterialDigest) &&
		a.validAudiences() &&
		(a.Job == nil || (a.FederationTokenAudience != "" && a.Job.valid())) &&
		pinnedImage(a.ApplicationImage) && validDirectArgs(a.ApplicationArgs) &&
		workloaddelivery.ValidConfigMapName(a.RuntimeClassName) &&
		a.RunAsUser > 0 && a.RunAsUser <= math.MaxInt32 && a.RunAsGroup > 0 && a.RunAsGroup <= math.MaxInt32
}

func (a DirectApproval) validAudiences() bool {
	if a.FederationTokenAudience != "" {
		return workloaddelivery.ValidFederatedAudiences(a.SubjectTokenAudience, a.FederationTokenAudience, a.VaultAudience)
	}
	return workloaddelivery.ValidSubjectTokenAudience(a.SubjectTokenAudience) &&
		(a.VaultAudience == "" || (workloaddelivery.ValidSubjectTokenAudience(a.VaultAudience) &&
			a.VaultAudience != a.SubjectTokenAudience))
}

func positiveDecimal(s string) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == s
}

func validDirectArgs(args []string) bool {
	variables := make(map[string]bool)
	files := make(map[string]bool)
	for len(args) >= 2 && args[0] == "--value-file" {
		variable, source, _ := strings.Cut(args[1], "=")
		version, destination, _ := strings.Cut(source, ":")
		file, inOutput := strings.CutPrefix(destination, workloaddelivery.OutputDirectory+"/")
		if len(variables) == maxVaultBindings || !vaultBindingName.MatchString(variable) || variables[variable] ||
			!positiveDecimal(version) || !inOutput || !vaultLiteral.MatchString(file) || files[file] {
			return false
		}
		variables[variable], files[file] = true, true
		args = args[2:]
	}
	return len(args) >= 2 && args[0] == "--" && args[1] != "" &&
		!slices.ContainsFunc(args[1:], func(arg string) bool { return strings.ContainsRune(arg, 0) })
}

func (h *handler) addDirectApproval(a DirectApproval) error {
	if _, managesNamespace := h.namespaces[a.Namespace]; !managesNamespace || !a.valid() {
		return errors.New("invalid installed direct workload approval")
	}
	profile, plan := a.profileKey(), a.planKey()
	if h.directApprovals[profile] == nil {
		h.directApprovals[profile] = make(map[directPlanKey]DirectApproval)
	}
	if _, exists := h.directApprovals[profile][plan]; exists {
		return errors.New("duplicate installed direct workload approval")
	}
	a.ApplicationArgs = slices.Clone(a.ApplicationArgs)
	if a.Job != nil {
		job := *a.Job
		a.Job = &job
	}
	h.directApprovals[profile][plan] = a
	h.directWorkloads[profile.workload] = struct{}{}
	return nil
}

func (p pod) profileKey() directProfileKey {
	return directProfileKey{directWorkloadKey{p.Metadata.Namespace, p.Spec.ServiceAccount}, p.Metadata.Annotations[ProfileAnnotation]}
}

func (p pod) planKey() directPlanKey {
	a := p.Metadata.Annotations
	return directPlanKey{a[ProfileDigestAnnotation], a[LaunchPlanAnnotation], a[GenerationAnnotation], a[RevisionAnnotation]}
}

func (p pod) requestsDirect() bool {
	for _, key := range directAnnotations {
		if _, set := p.Metadata.Annotations[key]; set {
			return true
		}
	}
	return false
}

func (p pod) sameDirectProfile(old pod) bool {
	if p.profileKey() != old.profileKey() || p.planKey() != old.planKey() {
		return false
	}
	for _, key := range directAnnotations {
		value, set := p.Metadata.Annotations[key]
		oldValue, oldSet := old.Metadata.Annotations[key]
		if value != oldValue || set != oldSet {
			return false
		}
	}
	return true
}

func (h *handler) checkPod(ctx context.Context, p, old pod, req request, mutate bool) ([]patchOperation, error) {
	profile := p.profileKey()
	if p.requestsDirect() {
		approval, ok := h.directApprovals[profile][p.planKey()]
		if !ok && h.deployments != nil {
			return h.checkDeploymentApproval(ctx, p, old, req, mutate)
		}
		if !ok {
			return nil, errors.New("direct workload delivery requires an installed approval")
		}
		if approval.Job != nil {
			if err := approval.Job.checkAdmission(p, old, req); err != nil {
				return nil, err
			}
		}
		return p.checkDirect(h.carrierImage, approval, mutate)
	}
	_, directWorkload := h.directWorkloads[profile.workload]
	if h.vaultAgentImage == "" || directWorkload {
		return nil, errors.New("installed launch profile does not allow stock Vault Injector delivery")
	}
	return p.check(h.carrierImage, h.vaultAgentImage, mutate)
}

func (p pod) checkDirect(carrierImage string, approval DirectApproval, mutate bool) ([]patchOperation, error) {
	a := p.Metadata.Annotations
	federationAudience, federationAnnotated := a[workloaddelivery.FederationAudienceAnnotation]
	if p.profileKey() != approval.profileKey() || p.planKey() != approval.planKey() ||
		a[workloaddelivery.ModeAnnotation] != workloaddelivery.ModeKanameJWT ||
		a[workloaddelivery.ConfigMapAnnotation] != approval.ConfigMap ||
		a[workloaddelivery.MaterialDigestAnnotation] != approval.MaterialDigest ||
		a[workloaddelivery.SubjectAudienceAnnotation] != approval.SubjectTokenAudience ||
		federationAudience != approval.FederationTokenAudience || federationAnnotated != (approval.FederationTokenAudience != "") {
		return nil, errors.New("Pod does not match the installed direct workload approval")
	}
	jobPrepareProfile, jobPrepareAnnotated := a[workloaddelivery.DurableJobPrepareAnnotation]
	if (approval.Job != nil) != jobPrepareAnnotated ||
		(jobPrepareAnnotated && jobPrepareProfile != workloaddelivery.DurableJobPrepareProfile) ||
		!p.matchesDirectJob(approval.Job) {
		return nil, errors.New("Pod controller does not match the installed direct workload approval")
	}
	for key := range a {
		if strings.HasPrefix(key, vaultPrefix) {
			return nil, errors.New("stock Vault Injector annotations are outside the direct workload profile")
		}
	}

	spec := p.Spec
	seccomp := spec.SecurityContext.Seccomp.Type
	if !p.workloadIsolated() || spec.HostNetwork || !isFalse(spec.EnableLinks) ||
		spec.RuntimeClass != approval.RuntimeClassName || seccomp != "RuntimeDefault" ||
		spec.SecurityContext.FSGroup != approval.RunAsGroup || len(spec.ResourceClaims) != 0 ||
		len(spec.Containers) != 1 || len(spec.InitContainers) < 1 || len(spec.InitContainers) > 2 {
		return nil, errors.New("Pod isolation or container topology does not match the direct workload profile")
	}
	app, installer := spec.Containers[0], spec.InitContainers[0]
	if !app.app() || app.Image != approval.ApplicationImage || !slices.Equal(app.Args, approval.ApplicationArgs) ||
		!app.directProcess(seccomp) || !directReadiness(app.ReadinessProbe) ||
		app.SecurityContext.User != approval.RunAsUser || app.SecurityContext.Group != approval.RunAsGroup ||
		installer.Name != carrierName || !installer.installer(carrierImage, seccomp) ||
		installer.SecurityContext.User != approval.RunAsUser || installer.SecurityContext.Group != approval.RunAsGroup ||
		!installer.directProcess(seccomp) || len(installer.ReadinessProbe) != 0 ||
		!directMounts(installer, directMount{launcherVolume, carrierPath, false}) {
		return nil, errors.New("application or launcher installer does not match the direct workload profile")
	}

	launcherMount := directMount{launcherVolume, launcherPath, true}
	outputMount := directMount{workloaddelivery.OutputVolume, workloaddelivery.OutputMount, true}
	input := directInputVolume(approval)
	output := directOutputVolume()
	if !mutate || len(spec.InitContainers) == 2 {
		if len(spec.InitContainers) != 2 || !directVolumes(spec.Volumes, input, output) ||
			!directMounts(app, launcherMount, outputMount) ||
			!spec.InitContainers[1].directDelivery(carrierImage, seccomp, app.SecurityContext, approval) {
			return nil, errors.New("direct workload delivery mutation is missing or invalid")
		}
		return nil, nil
	}
	if !directVolumes(spec.Volumes) || !directMounts(app, launcherMount) {
		return nil, errors.New("direct workload base Pod must only mount the launcher")
	}
	return directPatch(carrierImage, app.SecurityContext, approval, input, output), nil
}

func (c container) directProcess(seccomp string) bool {
	return c.SecurityContext.lockedDown(seccomp) &&
		(c.SecurityContext.Seccomp.Type == "" || c.SecurityContext.Seccomp.Type == "RuntimeDefault") &&
		c.oneShot() && !c.StdinOnce && c.WorkingDir == "" &&
		len(c.Environment) == 0 && len(c.EnvironmentFrom) == 0 &&
		c.StartupProbe == nil && c.LivenessProbe == nil &&
		directResources(c.Resources) &&
		(c.TerminationPath == "" || c.TerminationPath == "/dev/termination-log") &&
		(c.TerminationPolicy == "" || c.TerminationPolicy == "File")
}

func directResources(resources map[string]json.RawMessage) bool {
	for kind, raw := range resources {
		if kind != "requests" && kind != "limits" {
			return false
		}
		var quantities map[string]json.RawMessage
		if json.Unmarshal(raw, &quantities) != nil {
			return false
		}
		for name := range quantities {
			switch name {
			case "cpu", "memory", "ephemeral-storage":
			default:
				return false
			}
		}
	}
	return true
}

func directReadiness(probe map[string]json.RawMessage) bool {
	if len(probe) == 0 {
		return true
	}
	for key := range probe {
		switch key {
		case "httpGet", "periodSeconds", "timeoutSeconds", "initialDelaySeconds", "failureThreshold", "successThreshold":
		default:
			return false
		}
	}
	var get *struct {
		Host    string            `json:"host"`
		Scheme  string            `json:"scheme"`
		Headers []json.RawMessage `json:"httpHeaders"`
	}
	return json.Unmarshal(probe["httpGet"], &get) == nil && get != nil &&
		get.Host == "" && (get.Scheme == "" || get.Scheme == "HTTP") && len(get.Headers) == 0
}

func (c container) directDelivery(carrierImage, seccomp string, identity securityContext, approval DirectApproval) bool {
	return c.Name == workloaddelivery.ContainerName && c.Image == carrierImage &&
		slices.Equal(c.Command, []string{"/iori-launch"}) && slices.Equal(c.Args, approval.deliveryArgs()) &&
		c.directProcess(seccomp) && len(c.ReadinessProbe) == 0 &&
		c.SecurityContext.User == identity.User && c.SecurityContext.Group == identity.Group &&
		directMounts(c, directMount{workloaddelivery.InputVolume, workloaddelivery.InputMount, true},
			directMount{workloaddelivery.OutputVolume, workloaddelivery.OutputMount, false})
}

func (a DirectApproval) deliveryArgs() []string {
	args := []string{"--prepare-values", workloaddelivery.ConfigFile, a.MaterialDigest}
	if a.Job != nil {
		args = append(args, workloaddelivery.DurableJobPrepareArg)
	}
	return args
}
