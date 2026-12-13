// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const terminalJobTestUID = kubeobserve.UID("81e4083b-1785-400e-8431-22d90628ebb0")

func TestTerminalJobPolicyRequiresTrustedExactProtectedController(t *testing.T) {
	for _, tc := range []struct {
		name        string
		modify      func(*policyTestFixture)
		wantJobRead bool
		wantUID     kubeobserve.UID
	}{
		{name: "sealed Job", wantJobRead: true, wantUID: terminalJobTestUID},
		{name: "opt-out", modify: func(f *policyTestFixture) { f.config.TerminalJobRuntimeClass = "" }},
		{name: "no owner", modify: func(f *policyTestFixture) { f.pod.Metadata.OwnerReferences = nil }},
		{name: "competing controllers", modify: func(f *policyTestFixture) {
			f.pod.Metadata.OwnerReferences = append(f.pod.Metadata.OwnerReferences, policyOwnerReference{Kind: "ReplicaSet", Controller: true})
		}},
		{name: "non-controller", modify: func(f *policyTestFixture) { f.pod.Metadata.OwnerReferences[0].Controller = false }},
		{name: "wrong controller version", modify: func(f *policyTestFixture) { f.pod.Metadata.OwnerReferences[0].APIVersion = "batch/v1beta1" }},
		{name: "wrong Pod runtime class", modify: func(f *policyTestFixture) { f.pod.Spec.RuntimeClassName = "ordinary" }},
		{name: "missing Pod prepare profile", modify: func(f *policyTestFixture) { delete(f.pod.Metadata.Annotations, jobPrepareAnnotation) }},
		{name: "missing API Job", wantJobRead: true, modify: func(f *policyTestFixture) { f.job = nil }},
		{name: "recreated Job", wantJobRead: true, modify: func(f *policyTestFixture) {
			f.job["metadata"].(map[string]any)["uid"] = "22345678-1234-4567-890a-123456789012"
		}},
		{name: "legacy Job template", wantJobRead: true, modify: func(f *policyTestFixture) {
			template := f.job["spec"].(map[string]any)["template"].(map[string]any)
			delete(template["metadata"].(map[string]any)["annotations"].(map[string]string), jobPrepareAnnotation)
		}},
		{name: "different Job runtime class", wantJobRead: true, modify: func(f *policyTestFixture) {
			template := f.job["spec"].(map[string]any)["template"].(map[string]any)
			template["spec"].(map[string]any)["runtimeClassName"] = "other"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPolicyTestFixture(t)
			setTerminalJobPolicyFixture(f)
			if tc.modify != nil {
				tc.modify(f)
			}
			policy, err := NewKubernetesPolicy(f.config)
			if err != nil {
				t.Fatal(err)
			}
			got, err := policy.ResolveCreate(t.Context(), f.request, f.sandbox)
			if err != nil || got.TerminalJobUID != tc.wantUID || slices.Contains(f.paths(), f.jobPath) != tc.wantJobRead {
				t.Fatalf("terminal Job policy returned UID %q, err %v, requests %v", got.TerminalJobUID, err, f.paths())
			}
		})
	}
}

func setTerminalJobPolicyFixture(f *policyTestFixture) {
	const name = "iori-job-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	f.config.TerminalJobRuntimeClass = guardExecClass
	f.pod.Metadata.OwnerReferences = []policyOwnerReference{{
		APIVersion: "batch/v1", Kind: "Job", Name: name, UID: terminalJobTestUID, Controller: true,
	}}
	f.pod.Metadata.Annotations = map[string]string{jobPrepareAnnotation: jobPrepareV1}
	f.pod.Spec.RuntimeClassName, f.pod.Spec.RestartPolicy = guardExecClass, "Never"
	f.jobPath = "/apis/batch/v1/namespaces/account/jobs/" + name
	digest := "sha256:" + strings.Repeat("a", 64)
	f.job = map[string]any{
		"apiVersion": "batch/v1", "kind": "Job", "metadata": map[string]any{
			"name": name, "namespace": "account", "uid": terminalJobTestUID, "finalizers": []string{kubeobserve.JobRetentionFinalizer},
			"annotations": map[string]string{kubeobserve.JobNamespaceUIDAnnotation: string(f.namespaceUID), kubeobserve.JobKindAnnotation: kubeobserve.JobKindRun},
		},
		"spec": map[string]any{"suspend": false, "template": map[string]any{
			"metadata": map[string]any{"annotations": map[string]string{
				jobPrepareAnnotation: jobPrepareV1, launchadmission.ProfileAnnotation: "profile",
				launchadmission.ProfileDigestAnnotation: digest, launchadmission.LaunchPlanAnnotation: digest,
				launchadmission.GenerationAnnotation: "1", launchadmission.RevisionAnnotation: "1",
				workloaddelivery.ModeAnnotation:      workloaddelivery.ModeKanameJWT,
				workloaddelivery.ConfigMapAnnotation: "prepared-job", workloaddelivery.MaterialDigestAnnotation: digest,
				workloaddelivery.SubjectAudienceAnnotation:    "https://auth.example/subject",
				workloaddelivery.FederationAudienceAnnotation: "https://auth.example/federation",
			}},
			"spec": map[string]any{
				"restartPolicy": "Never", "runtimeClassName": guardExecClass,
				"serviceAccountName": f.pod.Spec.ServiceAccountName, "automountServiceAccountToken": false,
				"containers": []map[string]any{{
					"name": "app", "image": f.pod.Spec.Containers[0].Image,
					"command": []string{"/opt/iori-launch-bin/iori-launch"},
				}},
			},
		}},
	}
}
