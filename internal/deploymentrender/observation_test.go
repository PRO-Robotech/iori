// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestApprovedLaunchMatchesOnlyRenderedConfiguration(t *testing.T) {
	cfg, target, plan := renderFixture(t)
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	change, launch, err := renderer.RenderBaselineLaunch(t.Context(), cfg.Key, target, plan)
	if err != nil {
		t.Fatal(err)
	}
	repository, manifest, config := launch.OCI()
	image := cfg.ImageSource.(testImageSource).image
	if repository != "registry.test/services/web" || manifest != image.ManifestDigest || config != image.ConfigDigest ||
		!launch.IsDeployment(cfg.Object.Name, cfg.Object.UID) || launch.IsDeployment(cfg.Object.Name, "other-uid") {
		t.Fatal("approval did not bind the installed Deployment and the verified image")
	}
	var admitted map[string]any
	if err := json.Unmarshal(change.Template, &admitted); err != nil {
		t.Fatal(err)
	}
	admitted["apiVersion"], admitted["kind"] = "v1", "Pod"
	admitted["metadata"].(map[string]any)["namespace"] = cfg.Object.Namespace
	mutateApprovedDelivery(t, admitted, launch)
	spec := admitted["spec"].(map[string]any)
	spec["nodeSelector"].(map[string]any)["runtime.iori.example/guarded"] = "true"
	app := spec["containers"].([]any)[0].(map[string]any)
	app["readinessProbe"].(map[string]any)["successThreshold"] = float64(1)
	base, err := json.Marshal(admitted)
	if err != nil {
		t.Fatal(err)
	}
	if err := launch.VerifyPod(base); err != nil {
		t.Fatalf("persisted RuntimeClass and API defaults did not match the rendered launch: %v", err)
	}
	for _, test := range []struct {
		name   string
		change func(map[string]any, map[string]any)
	}{
		{"other argv", func(_, app map[string]any) {
			app["args"].([]any)[1] = "DATABASE_URL=8:/vault/secrets/prepared/database.json"
		}},
		{"extra env", func(_, app map[string]any) { app["env"] = []any{map[string]any{"name": "UNAPPROVED"}} }},
		{"extra mount", func(_, app map[string]any) {
			app["volumeMounts"] = append(app["volumeMounts"].([]any), map[string]any{})
		}},
		{"other probe", func(_, app map[string]any) { app["readinessProbe"].(map[string]any)["successThreshold"] = float64(2) }},
		{"other platform", func(spec, _ map[string]any) { spec["nodeSelector"].(map[string]any)["kubernetes.io/arch"] = "arm64" }},
		{"foreign token audience", func(spec, _ map[string]any) {
			for _, entry := range spec["volumes"].([]any) {
				volume := entry.(map[string]any)
				if volume["name"] == workloaddelivery.InputVolume {
					sources := volume["projected"].(map[string]any)["sources"].([]any)
					sources[3].(map[string]any)["serviceAccountToken"].(map[string]any)["audience"] = "foreign"
				}
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var modified map[string]any
			if err := json.Unmarshal(base, &modified); err != nil {
				t.Fatal(err)
			}
			spec := modified["spec"].(map[string]any)
			test.change(spec, spec["containers"].([]any)[0].(map[string]any))
			raw, err := json.Marshal(modified)
			if err != nil {
				t.Fatal(err)
			}
			if err := launch.VerifyPod(raw); err == nil {
				t.Fatal("changed persisted plan was accepted")
			}
		})
	}
}

func TestApprovedLaunchVerifiesAdmittedFederatedDelivery(t *testing.T) {
	cfg, target, plan := renderFixture(t)
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	change, launch, err := renderer.RenderBaselineLaunch(t.Context(), cfg.Key, target, plan)
	if err != nil {
		t.Fatal(err)
	}
	approval, template := launch.DirectDeploymentApproval()
	if approval == nil || approval.Namespace != cfg.Object.Namespace || approval.LaunchPlanDigest != plan.LaunchPlanDigest ||
		!bytes.Equal(template, change.Template) {
		t.Fatal("the Deployment approval did not carry the same rendered template")
	}
	template[0] = 0
	approval.ApplicationArgs[0] = "changed"
	again, sealed := launch.DirectDeploymentApproval()
	if !bytes.Equal(sealed, change.Template) || again.ApplicationArgs[0] == "changed" {
		t.Fatal("the returned approval exposed the renderer's state")
	}
	var pod map[string]any
	if err := json.Unmarshal(change.Template, &pod); err != nil {
		t.Fatal(err)
	}
	pod["apiVersion"], pod["kind"] = "v1", "Pod"
	metadata := pod["metadata"].(map[string]any)
	metadata["namespace"], metadata["name"], metadata["uid"] = cfg.Object.Namespace, "test-web-pod", "91d5417b-6303-440c-a2af-000000000001"
	annotations := metadata["annotations"].(map[string]any)
	audience, annotated := annotations[workloaddelivery.FederationAudienceAnnotation]
	if !annotated || audience != plan.DirectDelivery.FederationTokenAudience {
		t.Fatal("rendered the wrong protected federation annotation")
	}
	encodePod := func(t *testing.T, pod map[string]any) []byte {
		t.Helper()
		raw, err := json.Marshal(pod)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if err := launch.VerifyPod(encodePod(t, pod)); err == nil {
		t.Fatal("unmutated direct Pod matched the approved launch")
	}
	mutateApprovedDelivery(t, pod, launch)
	raw := encodePod(t, pod)
	if err := launch.VerifyPod(raw); err != nil {
		t.Fatalf("admitted direct Pod did not match the approved launch: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any, map[string]any)
	}{
		{"removed delivery mode", func(annotations, _ map[string]any) { delete(annotations, workloaddelivery.ModeAnnotation) }},
		{"changed federation audience", func(annotations, _ map[string]any) {
			annotations[workloaddelivery.FederationAudienceAnnotation] = "https://other.test"
		}},
		{"changed material", func(annotations, _ map[string]any) {
			annotations[workloaddelivery.MaterialDigestAnnotation] = testDigest("a")
		}},
		{"stock injection", func(annotations, _ map[string]any) { annotations[vaultPrefix+"agent-inject-status"] = "injected" }},
		{"other runtime class", func(_, spec map[string]any) { spec["runtimeClassName"] = "other-protected" }},
		{"other application UID", func(_, spec map[string]any) {
			app := spec["containers"].([]any)[0].(map[string]any)
			app["securityContext"].(map[string]any)["runAsUser"] = 20000
		}},
		{"other platform", func(_, spec map[string]any) { spec["nodeSelector"].(map[string]any)["kubernetes.io/arch"] = "arm64" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var modified map[string]any
			if err := json.Unmarshal(raw, &modified); err != nil {
				t.Fatal(err)
			}
			annotations := modified["metadata"].(map[string]any)["annotations"].(map[string]any)
			tc.mutate(annotations, modified["spec"].(map[string]any))
			if err := launch.VerifyPod(encodePod(t, modified)); err == nil {
				t.Fatal("changed direct Pod matched the approved launch")
			}
		})
	}
}

func mutateApprovedDelivery(t *testing.T, pod map[string]any, launch *ApprovedLaunch) {
	t.Helper()
	handler, err := launchadmission.New(launchadmission.Config{
		Namespaces: []string{launch.namespace}, CarrierImage: launch.carrier, DirectApprovals: []launchadmission.DirectApproval{*launch.direct},
	})
	if err != nil {
		t.Fatal(err)
	}
	requestBody := map[string]any{
		"uid": "fixture", "kind": map[string]any{"version": "v1", "kind": "Pod"},
		"resource":  map[string]any{"version": "v1", "resource": "pods"},
		"operation": "CREATE", "namespace": launch.namespace, "object": pod,
	}
	if job := launch.direct.Job; job != nil {
		requestBody["userInfo"] = map[string]string{"username": job.Creator, "uid": job.CreatorUID}
	}
	data, err := json.Marshal(map[string]any{
		"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": requestBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(data))
	request.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	handler.ServeHTTP(reply, request)
	var review struct {
		Response struct {
			Allowed   bool
			PatchType string
			Patch     []byte
		}
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &review) != nil || !review.Response.Allowed || review.Response.PatchType != "JSONPatch" {
		t.Fatalf("direct mutation refused the rendered Pod: %s", reply.Body.String())
	}
	var patches []struct {
		Op, Path string
		Value    any
	}
	if err := json.Unmarshal(review.Response.Patch, &patches); err != nil || len(patches) != 7 {
		t.Fatalf("invalid direct mutation patch: %s", review.Response.Patch)
	}
	spec := pod["spec"].(map[string]any)
	app := spec["containers"].([]any)[0].(map[string]any)
	installer := spec["initContainers"].([]any)[0].(map[string]any)
	for _, patch := range patches {
		if patch.Op != "add" {
			t.Fatalf("unexpected direct mutation operation: %s", patch.Op)
		}
		switch patch.Path {
		case "/spec/initContainers/0/command":
			installer["command"] = patch.Value
		case "/spec/initContainers/0/args":
			installer["args"] = patch.Value
		case "/spec/initContainers/0/volumeMounts/-":
			installer["volumeMounts"] = append(installer["volumeMounts"].([]any), patch.Value)
		case "/spec/volumes/-":
			spec["volumes"] = append(spec["volumes"].([]any), patch.Value)
		case "/spec/containers/0/volumeMounts/-":
			app["volumeMounts"] = append(app["volumeMounts"].([]any), patch.Value)
		default:
			t.Fatalf("unexpected direct mutation path: %s", patch.Path)
		}
	}
}
