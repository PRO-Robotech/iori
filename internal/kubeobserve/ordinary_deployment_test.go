// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestOrdinaryDeploymentVerifiesSealedShapeAndCurrentReadyAttempt(t *testing.T) {
	const (
		appImage  = "example.com/iori/apps/acc0123456789abcdefg--iap-0123456789abcdefg@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		initImage = "example.com/launch@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		probe     = `,"readinessProbe":{"httpGet":{"path":"/ready","port":8080,"scheme":"HTTP"}}`
	)
	main := strings.Replace(routedMain, "example.com/app:stable", appImage, 1)
	appConfig := "sha256:" + strings.Repeat("c", 64)
	cacheImage := strings.Replace(appImage, "acc0", "acc1", 1)
	initConfig := "sha256:" + strings.Repeat("d", 64)
	init := fmt.Sprintf(`,"initContainers":[{"name":"iori-launch-init","image":%q}]`, initImage)
	defaulted := strings.NewReplacer(
		`"metadata":{"labels"`, `"metadata":{"creationTimestamp":null,"labels"`,
		`"spec":{"serviceAccountName"`, `"spec":{"dnsPolicy":"ClusterFirst","restartPolicy":"Always","terminationGracePeriodSeconds":30,"serviceAccountName"`,
		`"readinessProbe":{`, `"readinessProbe":{"successThreshold":1,`,
	).Replace

	for _, tc := range []struct {
		name         string
		field, value string
		podsOnly     bool
		containerd   bool
		worker       bool
		success      bool
		failedStep   string
	}{
		{name: "exact active attempt", success: true},
		{name: "containerd verified app and init configs", containerd: true, success: true},
		{name: "same manifest cached by another application", containerd: true, podsOnly: true, success: true,
			field: `"imageID":` + strconv.Quote(appImage), value: `"imageID":` + strconv.Quote(cacheImage)},
		{name: "cached name must never replace the requested Pod image", containerd: true, podsOnly: true,
			field: `"image":` + strconv.Quote(appImage), value: `"image":` + strconv.Quote(cacheImage)},
		{name: "config from a different application", containerd: true, podsOnly: true, field: appConfig, value: initConfig,
			failedStep: "kubernetes_pods_open"},
		{name: "config from a different init", containerd: true, podsOnly: true, field: initConfig, value: appConfig},
		{name: "correct config with wrong app manifest", containerd: true, podsOnly: true, field: `"imageID":` + strconv.Quote(appImage), value: `"imageID":` + strconv.Quote(initImage)},
		{name: "correct config with wrong init manifest", containerd: true, podsOnly: true, field: `"imageID":` + strconv.Quote(initImage), value: `"imageID":` + strconv.Quote(appImage)},
		{name: "modified applied template", field: `"port":8080`, value: `"port":8081`, failedStep: "kubernetes_deployment_open"},
		{name: "missing kubelet HTTP probe", field: probe, podsOnly: true},
		{name: "sealed worker without probe", worker: true, success: true},
		{name: "different persisted shape", field: `"injected":"true"`, value: `"injected":"false"`, podsOnly: true},
		{name: "config-only application image", field: `"imageID":` + strconv.Quote(appImage), value: `"imageID":` + strconv.Quote("sha256:"+strings.Repeat("a", 64)), podsOnly: true},
		{name: "failed pinned init", field: `"exitCode":0`, value: `"exitCode":1`, podsOnly: true},
		{name: "config-only init image", field: `"imageID":` + strconv.Quote(initImage), value: `"imageID":` + strconv.Quote("sha256:"+strings.Repeat("b", 64)), podsOnly: true},
		{name: "init terminated after application started", field: `"finishedAt":"2026-12-04T23:59:59Z"`, value: `"finishedAt":"2026-12-05T00:00:01Z"`, podsOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := main
			if !tc.worker {
				app = strings.TrimSuffix(main, "}") + probe + "}"
			}
			attachContainers := func(template string) string {
				pinned := strings.ReplaceAll(template, "example.com/app:stable", appImage)
				return strings.ReplaceAll(pinned, main+"]", app+"]"+init)
			}
			sealed := attachContainers(routedTemplate("", "plan-a"))
			pods := []string{routedPod("pod-a"), routedPod("pod-b")}
			for i, pod := range pods {
				pod = attachContainers(pod)
				pod = strings.Replace(pod, fmt.Sprintf(`"uid":"uid-pod-%c"`, 'a'+i),
					fmt.Sprintf(`"uid":"35fc0342-f568-46e7-81fc-b32fa33e59a%d"`, i), 1)
				pod = strings.Replace(pod, `"containerID":`, `"imageID":`+strconv.Quote(appImage)+`,"containerID":`, 1)
				pod = strings.Replace(pod, `"containerStatuses":`, fmt.Sprintf(`"initContainerStatuses":[{"name":"iori-launch-init",
					"image":%q,"imageID":%q,"containerID":"containerd://init","restartCount":0,"ready":true,
					"state":{"terminated":{"exitCode":0,"containerID":"containerd://init",
					"startedAt":"2026-12-04T23:59:55Z","finishedAt":"2026-12-04T23:59:59Z"}}}],"containerStatuses":`, initImage, initImage), 1)
				if tc.containerd {
					// Model the containerd config digest before applying
					// the test-specific Pod or runtime status mutation.
					var item map[string]any
					if err := json.Unmarshal([]byte(pod), &item); err != nil {
						t.Fatal(err)
					}
					status := item["status"].(map[string]any)
					status["containerStatuses"].([]any)[0].(map[string]any)["image"] = appConfig
					status["initContainerStatuses"].([]any)[0].(map[string]any)["image"] = initConfig
					raw, err := json.Marshal(item)
					if err != nil {
						t.Fatal(err)
					}
					pod = string(raw)
				}
				if tc.podsOnly {
					if !strings.Contains(pod, tc.field) {
						t.Fatal("mutation did not match fixture")
					}
					pod = strings.ReplaceAll(pod, tc.field, tc.value)
				}
				if tc.success {
					var facts podJSON
					if err := facts.decode(json.RawMessage(pod), false); err != nil {
						t.Fatalf("invalid ready Pod fixture: %v", err)
					}
				}
				pods[i] = pod
			}
			replies := routedDeploymentFixtureForPods(2, pods...)
			for i, reply := range replies {
				if reply.path == provenanceDeploymentPath || reply.path == routedReplicaSetsPath {
					body := attachContainers(reply.body)
					if tc.field != "" && !tc.podsOnly {
						body = strings.ReplaceAll(body, tc.field, tc.value)
					}
					replies[i].body = defaulted(body)
				}
			}
			replies = slices.Insert(replies, 7, routedDeploymentResponse{path: "/api/v1/nodes/node-a",
				body: `{"kind":"Node","apiVersion":"v1","metadata":{"name":"node-a","uid":"node-uid","resourceVersion":"30"}}`})
			reader, requests := routedDeploymentTestReader(t, replies)
			query := routedDeploymentTestQuery()
			query.ManifestReference = appImage
			query.Ordinary = &OrdinaryDeploymentProof{RenderedTemplate: json.RawMessage(sealed), AllowUnprobedWorker: tc.worker, VerifyPod: func(raw json.RawMessage) error {
				var pod struct {
					Kind, APIVersion string
					Metadata         struct{ Annotations map[string]string }
				}
				if json.Unmarshal(raw, &pod) != nil || pod.Kind != "Pod" || pod.APIVersion != "v1" ||
					pod.Metadata.Annotations["injected"] != "true" {
					return ErrPodShapeMismatch
				}
				return nil
			}}
			query.Ordinary.VerifyImageConfig = func(ref, digest string) bool {
				return ref == appImage && digest == appConfig || ref == initImage && digest == initConfig
			}
			var finalStep string
			query.Ordinary.ReportStep = func(step string) { finalStep = step }
			result, err := reader.Observe(t.Context(), query)
			if tc.success {
				if err != nil || requests.Load() != int32(len(replies)) || len(result.Pods) != 2 ||
					result.Pods[0].NodeUID != "node-uid" || result.Pods[0].PodShapeDigest == "" {
					t.Fatalf("observation = %+v, requests = %d, error = %v", result, requests.Load(), err)
				}
			} else if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("invalid attempt remained available: %+v, error = %v", result, err)
			}
			if tc.failedStep != "" && finalStep != tc.failedStep {
				t.Fatalf("proof step = %q, want %q", finalStep, tc.failedStep)
			}
		})
	}
}

func TestOrdinaryContainerdCachedManifestRequiresSealedEvidence(t *testing.T) {
	const repository = "zot.test:5000/iori/apps/acc0123456789abcdefg--iap-0123456789abcdefg"
	manifest := "sha256:" + strings.Repeat("a", 64)
	config := "sha256:" + strings.Repeat("b", 64)
	ref := repository + "@" + manifest
	alias := strings.Replace(ref, "iap-0", "iap-1", 1)
	proof := &OrdinaryDeploymentProof{VerifyImageConfig: func(requested, digest string) bool {
		return requested == ref && digest == config
	}}
	status := ContainerStatus{ContainerID: "containerd://worker", ImageID: alias, Image: config}
	if !matchesApplicationRuntimeImage(status, ref, proof) || matchesRuntimeImage(status, ref, proof) {
		t.Fatal("only the sealed application should accept a corroborated containerd repository alias")
	}
	if matchesApplicationRuntimeImage(status, ref, nil) ||
		matchesApplicationRuntimeImage(status, ref, &OrdinaryDeploymentProof{}) {
		t.Fatal("cached image accepted without a config proof")
	}
	for _, tc := range []struct{ name, id, image, runtime string }{
		{"different registry", "other." + alias, config, status.ContainerID},
		{"other registry port", strings.Replace(alias, ":5000", ":5001", 1), config, status.ContainerID},
		{"unrelated repository", "zot.test:5000/external@" + manifest, config, status.ContainerID},
		{"malformed native repository", strings.Replace(alias, "--iap-", "--bad-", 1), config, status.ContainerID},
		{"different manifest", alias[:len(alias)-1] + "b", config, status.ContainerID},
		{"no repository", manifest, config, status.ContainerID},
		{"tagged image", strings.Split(alias, "@")[0] + ":latest", config, status.ContainerID},
		{"different config", alias, manifest, status.ContainerID},
		{"reference without config", alias, ref, status.ContainerID},
		{"other runtime", alias, config, "docker://worker"},
		{"unexpected image ID scheme", "docker-pullable://" + alias, config, status.ContainerID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ContainerStatus{ImageID: tc.id, Image: tc.image, ContainerID: tc.runtime}
			if matchesApplicationRuntimeImage(got, ref, proof) {
				t.Fatal("unproven image accepted")
			}
		})
	}
}
