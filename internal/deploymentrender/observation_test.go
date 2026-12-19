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
	cfg.ReadOnlyRootFilesystem = true
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	launch, err := renderer.RenderApprovedLaunch(t.Context(), cfg.Key, target, plan)
	if err != nil {
		t.Fatal(err)
	}
	repository, manifest, config := launch.OCI()
	image := cfg.ImageSource.(testImageSource).image
	if repository != "registry.test/services/web" || manifest != image.ManifestDigest || config != image.ConfigDigest ||
		!launch.IsDeployment(cfg.Object.Name, cfg.Object.UID) || launch.IsDeployment(cfg.Object.Name, "other-uid") {
		t.Fatal("approval did not bind the installed Deployment and the verified image")
	}
	projectPersisted := func() launchPod {
		t.Helper()
		var projected launchPod
		change, err := renderer.Render(t.Context(), cfg.Key, target, plan)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(change.Template, &projected); err != nil {
			t.Fatal(err)
		}
		// The existing admission checker covers the injected container and volume
		// shapes. This comparison additionally checks the expected footprint.
		projected.Metadata.Annotations[vaultPrefix+"agent-inject-status"] = "injected"
		projected.Spec.NodeSelector["runtime.iori.example/guarded"] = "true"
		projected.Spec.Containers[0].ReadinessProbe["successThreshold"] = float64(1)
		projected.Spec.Containers[0].VolumeMounts = append(projected.Spec.Containers[0].VolumeMounts, json.RawMessage("{}"))
		projected.Spec.Volumes = append(projected.Spec.Volumes, projected.Spec.Volumes[:2]...)
		projected.Spec.Volumes = append(projected.Spec.Volumes, projected.Spec.Volumes[0])
		return projected
	}
	if !launch.expected.matches(projectPersisted()) {
		t.Fatal("projected standard admission changes did not match the rendered plan")
	}
	for _, test := range []struct {
		name   string
		change func(*launchPod)
	}{
		{"other argv", func(p *launchPod) { p.Spec.Containers[0].Args[1] = "DATABASE_URL=8:/vault/secrets/database.json" }},
		{"other role", func(p *launchPod) { p.Metadata.Annotations[vaultPrefix+"role"] = "foreign-role" }},
		{"other version", func(p *launchPod) {
			p.Metadata.Annotations[vaultPrefix+"agent-inject-secret-bind-00"] = "platform/data/fixture?version=2"
		}},
		{"other audience", func(p *launchPod) {
			p.vaultTokenSources()[0]["serviceAccountToken"].(map[string]any)["audience"] = "foreign"
		}},
		{"extra env", func(p *launchPod) { p.Spec.Containers[0].Environment = []json.RawMessage{json.RawMessage("{}")} }},
		{"extra mount", func(p *launchPod) {
			p.Spec.Containers[0].VolumeMounts = append(p.Spec.Containers[0].VolumeMounts, json.RawMessage("{}"))
		}},
		{"other probe", func(p *launchPod) { p.Spec.Containers[0].ReadinessProbe["successThreshold"] = float64(2) }},
		{"other class", func(p *launchPod) { p.Spec.RuntimeClass = "unobserved" }},
		{"other platform", func(p *launchPod) { p.Spec.NodeSelector["kubernetes.io/arch"] = "arm64" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			pod := projectPersisted()
			test.change(&pod)
			if launch.expected.matches(pod) {
				t.Fatal("changed persisted plan was accepted")
			}
		})
	}
}

func TestApprovedLaunchVerifiesAdmittedDirectDelivery(t *testing.T) {
	t.Run("staged", func(t *testing.T) { verifyAdmittedDirectDelivery(t, false) })
	t.Run("federated", func(t *testing.T) { verifyAdmittedDirectDelivery(t, true) })
}

func verifyAdmittedDirectDelivery(t *testing.T, federated bool) {
	t.Helper()
	cfg, target, plan := directRenderFixture(t)
	if federated {
		setFederatedLaunchDigest(t, cfg, plan)
	}
	cfg.VaultAddress, cfg.VaultAgentImage, cfg.VaultTLSSecret, cfg.VaultTLSCAFile = "", "", "", ""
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
	if annotated != federated || (federated && audience != plan.DirectDelivery.FederationTokenAudience) {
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
