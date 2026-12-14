// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"errors"
	"maps"
	"net/http"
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
		wantErr     error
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
		{name: "missing Pod prepare profile", modify: func(f *policyTestFixture) {
			delete(f.pod.Metadata.Annotations, workloaddelivery.DurableJobPrepareAnnotation)
		}},
		{name: "missing API Job", wantJobRead: true, wantErr: ErrCreateDenied, modify: func(f *policyTestFixture) { f.job = nil }},
		{name: "Kubernetes Job auth unavailable", wantJobRead: true, wantErr: ErrPolicyUnavailable, modify: func(f *policyTestFixture) { f.jobStatus = http.StatusForbidden }},
		{name: "Kubernetes Job rate limited", wantJobRead: true, wantErr: ErrPolicyUnavailable, modify: func(f *policyTestFixture) { f.jobStatus = http.StatusTooManyRequests }},
		{name: "Kubernetes Job API unavailable", wantJobRead: true, wantErr: ErrPolicyUnavailable, modify: func(f *policyTestFixture) { f.jobStatus = http.StatusServiceUnavailable }},
		{name: "recreated Job", wantJobRead: true, wantErr: ErrCreateDenied, modify: func(f *policyTestFixture) {
			f.job["metadata"].(map[string]any)["uid"] = "22345678-1234-4567-890a-123456789012"
		}},
		{name: "legacy Job template", wantJobRead: true, wantErr: ErrCreateDenied, modify: func(f *policyTestFixture) {
			template := f.job["spec"].(map[string]any)["template"].(map[string]any)
			delete(template["metadata"].(map[string]any)["annotations"].(map[string]string), workloaddelivery.DurableJobPrepareAnnotation)
		}},
		{name: "Prepare init argv missing v1", wantJobRead: true, wantErr: ErrCreateDenied, modify: func(f *policyTestFixture) {
			f.pod.Spec.InitContainers[1].Args = f.pod.Spec.InitContainers[1].Args[:3]
		}},
		{name: "application output mount writable", wantJobRead: true, wantErr: ErrCreateDenied, modify: func(f *policyTestFixture) {
			f.pod.Spec.Containers[0].VolumeMounts[0].ReadOnly = false
		}},
		{name: "material differs from sealed Job", wantJobRead: true, wantErr: ErrCreateDenied, modify: func(f *policyTestFixture) {
			f.pod.Metadata.Annotations[workloaddelivery.MaterialDigestAnnotation] = "sha256:" + strings.Repeat("f", 64)
		}},
		{name: "different Job runtime class", wantJobRead: true, wantErr: ErrCreateDenied, modify: func(f *policyTestFixture) {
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
			if !errors.Is(err, tc.wantErr) || got.TerminalJobUID != tc.wantUID || slices.Contains(f.paths(), f.jobPath) != tc.wantJobRead {
				t.Fatalf("terminal Job policy returned UID %q, err %v, requests %v", got.TerminalJobUID, err, f.paths())
			}
			if tc.wantUID != "" {
				want := workloaddelivery.PrepareQuery{PodName: f.pod.Metadata.Name, PodUID: string(f.pod.Metadata.UID), ProfileID: "profile",
					LaunchPlanDigest: f.pod.Metadata.Annotations[launchadmission.LaunchPlanAnnotation],
					MaterialDigest:   f.pod.Metadata.Annotations[workloaddelivery.MaterialDigestAnnotation]}
				if got.PrepareQuery != want || got.PrepareWriterUID != 10001 {
					t.Fatalf("terminal marker expectation = %+v, writer %d", got.PrepareQuery, got.PrepareWriterUID)
				}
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
	const podUID = "88888888-aabb-4ccc-9ddd-eeeeeeeeeeee"
	f.pod.Metadata.UID, f.sandbox.Uid, f.request.SandboxConfig.Metadata.Uid = podUID, podUID, podUID
	f.pod.Spec.RuntimeClassName, f.pod.Spec.RestartPolicy = guardExecClass, "Never"
	f.jobPath = "/apis/batch/v1/namespaces/account/jobs/" + name
	digest := "sha256:" + strings.Repeat("a", 64)
	annotations := map[string]string{
		workloaddelivery.DurableJobPrepareAnnotation: workloaddelivery.DurableJobPrepareProfile, launchadmission.ProfileAnnotation: "profile",
		launchadmission.ProfileDigestAnnotation: digest, launchadmission.LaunchPlanAnnotation: digest,
		launchadmission.GenerationAnnotation: "1", launchadmission.RevisionAnnotation: "1",
		workloaddelivery.ModeAnnotation:      workloaddelivery.ModeKanameJWT,
		workloaddelivery.ConfigMapAnnotation: "prepared-job", workloaddelivery.MaterialDigestAnnotation: digest,
		workloaddelivery.SubjectAudienceAnnotation:    "https://auth.example/subject",
		workloaddelivery.FederationAudienceAnnotation: "https://auth.example/federation",
	}
	f.pod.Metadata.Annotations = maps.Clone(annotations)
	const carrierImage = "registry.example/launcher@" + "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	installer := policyContainer{Name: "iori-launch-init", Image: carrierImage, Command: []string{"/iori-launch"}, Args: []string{"--install"}}
	prepare := policyContainer{Name: workloaddelivery.ContainerName, Image: carrierImage, Command: []string{"/iori-launch"},
		Args:         []string{"--prepare-values", workloaddelivery.ConfigFile, digest, workloaddelivery.DurableJobPrepareArg},
		VolumeMounts: []policyMount{{Name: workloaddelivery.OutputVolume, Path: workloaddelivery.OutputMount}},
	}
	prepare.SecurityContext.RunAsUser = 10001
	f.pod.Spec.InitContainers = []policyContainer{installer, prepare}
	app := &f.pod.Spec.Containers[0]
	app.Command = []string{"/opt/iori-launch-bin/iori-launch"}
	app.SecurityContext.RunAsUser = 10001
	app.VolumeMounts = []policyMount{{Name: workloaddelivery.OutputVolume, Path: workloaddelivery.OutputMount, ReadOnly: true}}
	f.pod.Spec.Volumes = []policyVolume{{Name: workloaddelivery.OutputVolume, EmptyDir: &struct {
		Medium string `json:"medium"`
	}{Medium: "Memory"}}}
	f.job = map[string]any{
		"apiVersion": "batch/v1", "kind": "Job", "metadata": map[string]any{
			"name": name, "namespace": "account", "uid": terminalJobTestUID, "finalizers": []string{kubeobserve.JobRetentionFinalizer},
			"annotations": map[string]string{kubeobserve.JobNamespaceUIDAnnotation: string(f.namespaceUID), kubeobserve.JobKindAnnotation: kubeobserve.JobKindRun},
		},
		"spec": map[string]any{"suspend": false, "template": map[string]any{
			"metadata": map[string]any{"annotations": annotations},
			"spec": map[string]any{
				"restartPolicy": "Never", "runtimeClassName": guardExecClass,
				"serviceAccountName": f.pod.Spec.ServiceAccountName, "automountServiceAccountToken": false,
				"initContainers": []policyContainer{installer},
				"containers":     []policyContainer{*app},
			},
		}},
	}
}
