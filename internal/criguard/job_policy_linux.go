// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"encoding/json"
	"math"
	"regexp"
	"slices"

	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

var terminalJobName = regexp.MustCompile(`^iori-job-[0-9a-f]{52}$`)

type policyOwnerReference struct {
	APIVersion string          `json:"apiVersion"`
	Kind       string          `json:"kind"`
	Name       string          `json:"name"`
	UID        kubeobserve.UID `json:"uid"`
	Controller bool            `json:"controller"`
}

// terminalJobPrepare derives the expected marker identity from the protected
// Job template and the exact, admitted Pod observed through Kubernetes.
func (p *KubernetesPolicy) terminalJobPrepare(ctx context.Context, token string, pod policyPod, decision CreateDecision) (
	kubeobserve.UID, workloaddelivery.PrepareQuery, uint32, error,
) {
	if p.terminalJobRuntimeClass == "" || pod.Spec.RuntimeClassName != p.terminalJobRuntimeClass ||
		pod.Spec.RestartPolicy != "Never" || pod.Metadata.Annotations[workloaddelivery.DurableJobPrepareAnnotation] != workloaddelivery.DurableJobPrepareProfile ||
		!jwsv1.ValidJTI(string(pod.Metadata.UID)) || !workloaddelivery.ValidConfigMapName(pod.Metadata.Name) {
		return "", workloaddelivery.PrepareQuery{}, 0, nil
	}
	var owner policyOwnerReference
	for _, candidate := range pod.Metadata.OwnerReferences {
		if !candidate.Controller {
			continue
		}
		if owner.Controller {
			return "", workloaddelivery.PrepareQuery{}, 0, nil
		}
		owner = candidate
	}
	if !owner.Controller || owner.APIVersion != "batch/v1" || owner.Kind != "Job" ||
		!terminalJobName.MatchString(owner.Name) || !jwsv1.ValidJTI(string(owner.UID)) || owner.UID == pod.Metadata.UID {
		return "", workloaddelivery.PrepareQuery{}, 0, nil
	}

	var job struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			policyMetadata
			Annotations map[string]string      `json:"annotations"`
			Finalizers  []string               `json:"finalizers"`
			Owners      []policyOwnerReference `json:"ownerReferences"`
		} `json:"metadata"`
		Spec struct {
			Suspend  *bool           `json:"suspend"`
			Template json.RawMessage `json:"template"`
		} `json:"spec"`
	}
	ns := pod.Metadata.Namespace
	jobPath := "/apis/batch/v1/namespaces/" + ns + "/jobs/" + owner.Name
	if err := p.read(ctx, jobPath, token, &job); err != nil {
		return "", workloaddelivery.PrepareQuery{}, 0, err
	}
	if job.APIVersion != "batch/v1" || job.Kind != "Job" ||
		job.Metadata.Name != owner.Name || job.Metadata.Namespace != ns || job.Metadata.UID != owner.UID ||
		job.Metadata.DeletionTimestamp != nil || len(job.Metadata.Owners) != 0 ||
		!slices.Contains(job.Metadata.Finalizers, kubeobserve.JobRetentionFinalizer) ||
		job.Metadata.Annotations[kubeobserve.JobNamespaceUIDAnnotation] != string(decision.NamespaceUID) ||
		job.Metadata.Annotations[kubeobserve.JobKindAnnotation] != kubeobserve.JobKindRun ||
		job.Spec.Suspend == nil || *job.Spec.Suspend {
		return "", workloaddelivery.PrepareQuery{}, 0, ErrCreateDenied
	}
	var template struct {
		Spec struct {
			RuntimeClassName string            `json:"runtimeClassName"`
			Containers       []policyContainer `json:"containers"`
			InitContainers   []policyContainer `json:"initContainers"`
		} `json:"spec"`
	}
	profile, protected := jobadmission.ReadProtectedTemplate(job.Spec.Template, pod.Spec.ServiceAccountName)
	if json.Unmarshal(job.Spec.Template, &template) != nil || !protected ||
		template.Spec.RuntimeClassName != p.terminalJobRuntimeClass ||
		profile.Image.Registry+"/"+profile.Image.Repository != decision.Expected.Repository ||
		profile.Image.Digest != decision.Expected.ManifestDigest ||
		!matchesPrepareAnnotations(pod.Metadata.Annotations, profile) ||
		len(template.Spec.Containers) != 1 || len(template.Spec.InitContainers) != 1 ||
		!pod.matchesPrepareContainers(template.Spec.Containers[0], template.Spec.InitContainers[0], profile.MaterialDigest) {
		return "", workloaddelivery.PrepareQuery{}, 0, ErrCreateDenied
	}
	return owner.UID, workloaddelivery.PrepareQuery{
		PodName: pod.Metadata.Name, PodUID: string(pod.Metadata.UID), ProfileID: profile.ProfileID,
		LaunchPlanDigest: profile.LaunchPlanDigest, MaterialDigest: profile.MaterialDigest,
	}, uint32(template.Spec.Containers[0].SecurityContext.RunAsUser), nil
}

func matchesPrepareAnnotations(annotations map[string]string, profile jobadmission.ProtectedTemplate) bool {
	return annotations[launchadmission.ProfileAnnotation] == profile.ProfileID &&
		annotations[launchadmission.ProfileDigestAnnotation] == profile.ProfileDigest &&
		annotations[launchadmission.LaunchPlanAnnotation] == profile.LaunchPlanDigest &&
		annotations[launchadmission.GenerationAnnotation] == profile.Generation &&
		annotations[launchadmission.RevisionAnnotation] == profile.Revision &&
		annotations[workloaddelivery.ModeAnnotation] == workloaddelivery.ModeKanameJWT &&
		annotations[workloaddelivery.MaterialDigestAnnotation] == profile.MaterialDigest &&
		annotations[workloaddelivery.ConfigMapAnnotation] == profile.ConfigMap &&
		annotations[workloaddelivery.SubjectAudienceAnnotation] == profile.SubjectAudience &&
		annotations[workloaddelivery.FederationAudienceAnnotation] == profile.FederationAudience
}

type policyMount struct {
	Name        string `json:"name"`
	Path        string `json:"mountPath"`
	ReadOnly    bool   `json:"readOnly"`
	SubPath     string `json:"subPath"`
	SubPathExpr string `json:"subPathExpr"`
	Propagation string `json:"mountPropagation"`
}

type policyVolume struct {
	Name     string `json:"name"`
	EmptyDir *struct {
		Medium string `json:"medium"`
	} `json:"emptyDir"`
}

func (pod policyPod) matchesPrepareContainers(sealedApp, sealedInstaller policyContainer, materialDigest string) bool {
	if len(pod.Spec.Containers) != 1 || len(pod.Spec.InitContainers) != 2 || len(pod.Spec.EphemeralContainers) != 0 {
		return false
	}
	app, installer, prepare := pod.Spec.Containers[0], pod.Spec.InitContainers[0], pod.Spec.InitContainers[1]
	uid := sealedApp.SecurityContext.RunAsUser
	_, carrierErr := spec.ParseImage(sealedInstaller.Image)
	if carrierErr != nil || uid <= 0 || uid > math.MaxUint32 || app.SecurityContext.RunAsUser != uid || prepare.SecurityContext.RunAsUser != uid ||
		app.Name != managedContainerName || app.Image != sealedApp.Image ||
		!slices.Equal(app.Command, sealedApp.Command) || !slices.Equal(app.Args, sealedApp.Args) ||
		sealedInstaller.Name != "iori-launch-init" || installer.Name != sealedInstaller.Name ||
		installer.Image != sealedInstaller.Image || !slices.Equal(sealedInstaller.Command, []string{"/iori-launch"}) ||
		!slices.Equal(sealedInstaller.Args, []string{"--install"}) ||
		!slices.Equal(installer.Command, sealedInstaller.Command) || !slices.Equal(installer.Args, sealedInstaller.Args) ||
		prepare.Name != workloaddelivery.ContainerName || prepare.Image != sealedInstaller.Image ||
		!slices.Equal(prepare.Command, []string{"/iori-launch"}) ||
		!slices.Equal(prepare.Args, []string{"--prepare-values", workloaddelivery.ConfigFile, materialDigest, workloaddelivery.DurableJobPrepareArg}) ||
		!app.hasPrepareMount(true) || !prepare.hasPrepareMount(false) ||
		slices.ContainsFunc(installer.VolumeMounts, func(m policyMount) bool { return m.Name == workloaddelivery.OutputVolume }) {
		return false
	}
	var found bool
	for _, v := range pod.Spec.Volumes {
		if v.Name != workloaddelivery.OutputVolume {
			continue
		}
		if found || v.EmptyDir == nil || v.EmptyDir.Medium != "Memory" {
			return false
		}
		found = true
	}
	return found
}

func (c policyContainer) hasPrepareMount(readOnly bool) bool {
	var found bool
	for _, m := range c.VolumeMounts {
		if m.Name != workloaddelivery.OutputVolume && m.Path != workloaddelivery.OutputMount {
			continue
		}
		if found || m != (policyMount{Name: workloaddelivery.OutputVolume, Path: workloaddelivery.OutputMount, ReadOnly: readOnly}) {
			return false
		}
		found = true
	}
	return found
}
