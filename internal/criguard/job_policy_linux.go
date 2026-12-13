// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"

	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	jobPrepareAnnotation = "iori.pro-robotech.io/job-prepare"
	jobPrepareV1         = "v1"
)

var terminalJobName = regexp.MustCompile(`^iori-job-[0-9a-f]{52}$`)

type policyOwnerReference struct {
	APIVersion string          `json:"apiVersion"`
	Kind       string          `json:"kind"`
	Name       string          `json:"name"`
	UID        kubeobserve.UID `json:"uid"`
	Controller bool            `json:"controller"`
}

func (p *KubernetesPolicy) terminalJobUID(ctx context.Context, token string, pod policyPod, decision CreateDecision) kubeobserve.UID {
	if p.terminalJobRuntimeClass == "" || pod.Spec.RuntimeClassName != p.terminalJobRuntimeClass ||
		pod.Spec.RestartPolicy != "Never" || pod.Metadata.Annotations[jobPrepareAnnotation] != jobPrepareV1 {
		return ""
	}
	var owner policyOwnerReference
	for _, candidate := range pod.Metadata.OwnerReferences {
		if !candidate.Controller {
			continue
		}
		if owner.Controller {
			return ""
		}
		owner = candidate
	}
	if !owner.Controller || owner.APIVersion != "batch/v1" || owner.Kind != "Job" ||
		!terminalJobName.MatchString(owner.Name) || !jwsv1.ValidJTI(string(owner.UID)) || owner.UID == pod.Metadata.UID {
		return ""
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
	if err := p.read(ctx, jobPath, token, &job); err != nil || job.APIVersion != "batch/v1" || job.Kind != "Job" ||
		job.Metadata.Name != owner.Name || job.Metadata.Namespace != ns || job.Metadata.UID != owner.UID ||
		job.Metadata.DeletionTimestamp != nil || len(job.Metadata.Owners) != 0 ||
		!slices.Contains(job.Metadata.Finalizers, kubeobserve.JobRetentionFinalizer) ||
		job.Metadata.Annotations[kubeobserve.JobNamespaceUIDAnnotation] != string(decision.NamespaceUID) ||
		job.Metadata.Annotations[kubeobserve.JobKindAnnotation] != kubeobserve.JobKindRun ||
		job.Spec.Suspend == nil || *job.Spec.Suspend {
		return ""
	}
	var template struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
		Spec struct {
			RuntimeClassName string `json:"runtimeClassName"`
		} `json:"spec"`
	}
	profile, protected := jobadmission.ReadProtectedTemplate(job.Spec.Template, pod.Spec.ServiceAccountName)
	if json.Unmarshal(job.Spec.Template, &template) != nil || !protected ||
		template.Metadata.Annotations[jobPrepareAnnotation] != jobPrepareV1 ||
		template.Spec.RuntimeClassName != p.terminalJobRuntimeClass ||
		profile.Image.Registry+"/"+profile.Image.Repository != decision.Expected.Repository ||
		profile.Image.Digest != decision.Expected.ManifestDigest {
		return ""
	}
	return owner.UID
}
