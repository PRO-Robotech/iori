// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"crypto/sha256"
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
		name          string
		field, value  string
		podsOnly      bool
		containerd    bool
		worker        bool
		success       bool
		failedStep    string
		templateProof string
		wantError     error
	}{
		{name: "exact active attempt", success: true},
		{name: "exact normalized template digest", templateProof: "digest", success: true},
		{name: "modified applied template with digest proof", templateProof: "digest", field: `"port":8080`,
			value: `"port":8081`, failedStep: "kubernetes_deployment_open", wantError: ErrPodShapeMismatch},
		{name: "ambiguous raw and digest proof", templateProof: "both", wantError: ErrInvalidRoutedDeploymentQuery},
		{name: "missing template proof", templateProof: "missing", wantError: ErrInvalidRoutedDeploymentQuery},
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
			if tc.templateProof == "digest" || tc.templateProof == "both" {
				var err error
				query.Ordinary.TemplateSHA256, err = OrdinaryTemplateDigest(query.Ordinary.RenderedTemplate)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.templateProof == "digest" || tc.templateProof == "missing" {
				query.Ordinary.RenderedTemplate = nil
			}
			var finalStep string
			query.Ordinary.ReportStep = func(step string) { finalStep = step }
			result, err := reader.Observe(t.Context(), query)
			if tc.success {
				if err != nil || requests.Load() != int32(len(replies)) || len(result.Pods) != 2 ||
					result.Pods[0].NodeUID != "node-uid" || result.Pods[0].PodShapeDigest == "" {
					t.Fatalf("observation = %+v, requests = %d, error = %v", result, requests.Load(), err)
				}
			} else {
				want := tc.wantError
				if want == nil {
					want = ErrUnavailable
				}
				if !errors.Is(err, want) || len(result.Cohort) != 0 || len(result.Pods) != 0 {
					t.Fatalf("invalid attempt returned %+v, error = %v, want %v", result, err, want)
				}
				if want == ErrInvalidRoutedDeploymentQuery && requests.Load() != 0 {
					t.Fatalf("invalid query sent %d requests", requests.Load())
				}
			}
			if tc.failedStep != "" && finalStep != tc.failedStep {
				t.Fatalf("proof step = %q, want %q", finalStep, tc.failedStep)
			}
		})
	}
}

func TestOrdinaryTemplateDigestMatchesRawTemplateNormalization(t *testing.T) {
	const rendered = `{
		"metadata":{"labels":{"b":"two","a":"one"}},
		"spec":{"serviceAccountName":"app-a",
			"containers":[{"name":"app","image":"example.test/app:v1","command":["/run","serve"],"args":["--a","--b"],
				"readinessProbe":{"httpGet":{"path":"/ready","port":8080}}}],
			"initContainers":[{"name":"init","image":"example.test/init:v1"}],
			"volumes":[{"name":"inputs","projected":{"sources":[{"configMap":{"name":"app-inputs"}}]}}]}
	}`
	const defaulted = `{
		"spec":{"terminationGracePeriodSeconds":30,"schedulerName":"default-scheduler","dnsPolicy":"ClusterFirst",
			"restartPolicy":"Always","serviceAccount":"app-a","serviceAccountName":"app-a",
			"volumes":[{"projected":{"defaultMode":420,"sources":[{"configMap":{"name":"app-inputs"}}]},"name":"inputs"}],
			"initContainers":[{"name":"init","image":"example.test/init:v1","resources":{},"imagePullPolicy":"IfNotPresent",
				"terminationMessagePath":"/dev/termination-log","terminationMessagePolicy":"File"}],
			"containers":[{"readinessProbe":{"successThreshold":1,"httpGet":{"port":8080,"path":"/ready"}},
				"args":["--a","--b"],"command":["/run","serve"],"image":"example.test/app:v1","name":"app",
				"resources":{},"imagePullPolicy":"IfNotPresent","terminationMessagePath":"/dev/termination-log",
				"terminationMessagePolicy":"File"}]},
		"metadata":{"creationTimestamp":null,"labels":{"a":"one","b":"two"}}
	}`
	const exactNumber = `"terminationGracePeriodSeconds":9007199254740992`
	exact := strings.Replace(defaulted, `"terminationGracePeriodSeconds":30`, exactNumber, 1)
	for _, tc := range []struct {
		name, sealed, observed string
		want                   bool
	}{
		{"recognized API defaults and object key order", rendered, defaulted, true},
		{"non-default probe threshold", rendered, strings.Replace(defaulted, `"successThreshold":1`, `"successThreshold":2`, 1), false},
		{"non-default policy", rendered, strings.Replace(defaulted, "ClusterFirst", "Default", 1), false},
		{"mismatched ServiceAccount alias", rendered, strings.Replace(defaulted, `"serviceAccount":"app-a"`, `"serviceAccount":"foreign"`, 1), false},
		{"non-default projected mode", rendered, strings.Replace(defaulted, `"defaultMode":420`, `"defaultMode":384`, 1), false},
		{"mutated app command", rendered, strings.Replace(defaulted, `"/run","serve"`, `"/run","exec"`, 1), false},
		{"reordered args", rendered, strings.Replace(defaulted, `"--a","--b"`, `"--b","--a"`, 1), false},
		{"modified init image", rendered, strings.Replace(defaulted, "example.test/init:v1", "example.test/init:v2", 1), false},
		{"extra metadata", rendered, strings.Replace(defaulted, `"creationTimestamp":null`, `"creationTimestamp":null,"annotations":{"example.test/extra":"true"}`, 1), false},
		{"lexically different numeric default", rendered, strings.Replace(defaulted, `"defaultMode":420`, `"defaultMode":420.0`, 1), false},
		{"adjacent integers beyond float64 precision", exact, strings.Replace(exact, "9007199254740992", "9007199254740993", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sealed, observed := json.RawMessage(tc.sealed), json.RawMessage(tc.observed)
			digest, err := OrdinaryTemplateDigest(sealed)
			if err != nil || digest == ([sha256.Size]byte{}) {
				t.Fatalf("sealed digest = %x, error = %v", digest, err)
			}
			live, err := OrdinaryTemplateDigest(observed)
			if err != nil {
				t.Fatalf("observed template digest: %v", err)
			}
			proof := OrdinaryDeploymentProof{TemplateSHA256: digest}
			if raw := matchesOrdinaryTemplate(observed, sealed); raw != tc.want || (digest == live) != tc.want ||
				proof.matchesTemplate(observed) != tc.want {
				t.Fatalf("raw match = %t, sealed digest = %x, observed digest = %x, want match = %t", raw, digest, live, tc.want)
			}
		})
	}
}

func TestOrdinaryTemplateDigestRejectsInvalidTemplate(t *testing.T) {
	for _, tc := range []struct{ name, raw string }{
		{"empty", ""},
		{"not an object", `null`},
		{"missing spec", `{"metadata":{}}`},
		{"malformed spec", `{"spec":[]}`},
		{"malformed metadata", `{"metadata":null,"spec":{}}`},
		{"extra root field", `{"spec":{},"status":{}}`},
		{"duplicate root field", `{"spec":{},"spec":{}}`},
		{"duplicate nested field", `{"spec":{"containers":[{"name":"a","name":"b"}]}}`},
		{"trailing document", `{"spec":{}}{}`},
		{"invalid UTF-8", "{\"spec\":{\"name\":\"\xff\"}}"},
		{"oversize", `{"spec":{}}` + strings.Repeat(" ", maxPageBytes)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := OrdinaryTemplateDigest(json.RawMessage(tc.raw))
			if digest != ([sha256.Size]byte{}) || !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("invalid template returned digest = %x, error = %v", digest, err)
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
