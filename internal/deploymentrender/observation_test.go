// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"encoding/json"
	"testing"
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
