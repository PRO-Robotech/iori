// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestValidateSlotBeforeDeploymentCreation(t *testing.T) {
	cfg, _, _ := renderFixture(t)
	source := cfg.ImageSource
	cfg.Object.UID, cfg.ImageSource = "", nil
	if err := ValidateSlot(cfg); err != nil {
		t.Fatalf("valid rendering inputs before CREATE: %v", err)
	}
	cfg.ImageSource = source
	if renderer, err := New(cfg); err == nil || renderer != nil {
		t.Fatalf("initialized a renderer without a native UID: %v", err)
	}
	cfg.CarrierImage = "invalid-image"
	if err := ValidateSlot(cfg); err == nil {
		t.Fatal("an invalid static renderer profile survived preflight")
	}
}

func TestRenderApprovedSlot(t *testing.T) {
	cfg, target, plan := renderFixture(t)
	cfg.ReadOnlyRootFilesystem = true
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Labels["app"] = "untrusted-change"
	change, err := renderer.Render(t.Context(), cfg.Key, target, plan)
	if err != nil || change.Replicas != 3 {
		t.Fatalf("render returned replicas %d and error %v", change.Replicas, err)
	}
	slices.Reverse(plan.Bindings)
	slices.Reverse(plan.Render)
	again, err := renderer.Render(t.Context(), cfg.Key, target, plan)
	if err != nil || !bytes.Equal(again.Template, change.Template) {
		t.Fatalf("render order changed the canonical template: %v", err)
	}
	var pod map[string]any
	if err := json.Unmarshal(change.Template, &pod); err != nil {
		t.Fatal(err)
	}
	metadata := pod["metadata"].(map[string]any)
	labels := metadata["labels"].(map[string]any)
	if !reflect.DeepEqual(labels, map[string]any{"app": "test-web", "slot": "blue"}) {
		t.Fatalf("render used unexpected labels %v", labels)
	}
	annotations := metadata["annotations"].(map[string]any)
	for name, value := range map[string]string{
		ProfileAnnotation: plan.ProfileID, GenerationAnnotation: "7", RevisionAnnotation: "11",
		LaunchPlanAnnotation: plan.LaunchPlanDigest, ProfileDigestAnnotation: plan.ProfileDigest,
		vaultPrefix + "auth-path": "auth/kubernetes-cluster", vaultPrefix + "role": plan.VaultRole,
		vaultPrefix + "service": cfg.VaultAddress, vaultPrefix + "agent-image": cfg.VaultAgentImage,
		vaultPrefix + "ca-cert": "/vault/tls/vault-ca.pem", vaultPrefix + "tls-skip-verify": "false",
		vaultPrefix + "agent-inject-perms-bind-00": "0400", vaultPrefix + "agent-inject-file-bind-00": "database.json",
		vaultPrefix + "agent-inject-secret-bind-00": "iori/data/database/db-example/5?version=7",
		vaultPrefix + "agent-inject-template-bind-00": `{{- with secret "iori/data/database/db-example/5?version=7" -}}` +
			`{"kvVersion":{{ .Data.metadata.version | toJSON }},"value":{{ index .Data.data "url" | toJSON }}}{{- end -}}`,
		vaultPrefix + "agent-inject-secret-bind-01": "iori/data/config/mode/2?version=1",
	} {
		if annotations[name] != value {
			t.Errorf("annotation %s is %q, wanted %q", name, annotations[name], value)
		}
	}
	spec := pod["spec"].(map[string]any)
	app := spec["containers"].([]any)[0].(map[string]any)
	if spec["serviceAccountName"] != cfg.Key.Address.ApplicationID || spec["automountServiceAccountToken"] != false ||
		spec["runtimeClassName"] != cfg.RuntimeClassName || spec["enableServiceLinks"] != false ||
		!reflect.DeepEqual(spec["nodeSelector"], map[string]any{"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"}) {
		t.Fatalf("render did not pin the runtime and ServiceAccount: %v", spec)
	}
	if app["image"] != "registry.test/services/web@"+testDigest("a") || app["env"] != nil || app["envFrom"] != nil ||
		app["securityContext"].(map[string]any)["readOnlyRootFilesystem"] != true ||
		!reflect.DeepEqual(app["command"], []any{"/opt/iori-launch-bin/iori-launch"}) ||
		!reflect.DeepEqual(app["args"], []any{"--value-file", "DATABASE_URL=7:/vault/secrets/database.json", "--value-file",
			"MODE=1:/vault/secrets/mode.json", "--", "/app", "literal $$(MODE)", "$$$$", ""}) {
		t.Errorf("render changed application image or launch semantics: %v", app)
	}
	probe := app["readinessProbe"].(map[string]any)
	if !reflect.DeepEqual(probe["httpGet"], map[string]any{"path": "/ready", "port": float64(8081), "scheme": "HTTP"}) ||
		probe["periodSeconds"] != float64(5) || probe["timeoutSeconds"] != float64(2) || probe["failureThreshold"] != float64(3) {
		t.Errorf("unexpected readiness probe: %v", probe)
	}
	volumes := spec["volumes"].([]any)
	wantToken := map[string]any{"name": "vault-auth", "projected": map[string]any{"sources": []any{
		map[string]any{"serviceAccountToken": map[string]any{"audience": plan.VaultAudience, "expirationSeconds": float64(600), "path": "token"}},
	}}}
	if len(volumes) != 2 || !reflect.DeepEqual(volumes[1], wantToken) {
		t.Fatalf("unexpected Vault JWT projection: %v", volumes)
	}
	verifyStructuralAdmission(t, cfg, pod)
}

func TestRenderDirectDelivery(t *testing.T) {
	cfg, target, plan := directRenderFixture(t)
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	change, err := renderer.Render(t.Context(), cfg.Key, target, plan)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(plan.Bindings)
	slices.Reverse(plan.Render)
	again, err := renderer.Render(t.Context(), cfg.Key, target, plan)
	if err != nil || !bytes.Equal(again.Template, change.Template) {
		t.Fatalf("binding order changed the direct template: %v", err)
	}
	var pod map[string]any
	if err := json.Unmarshal(change.Template, &pod); err != nil {
		t.Fatal(err)
	}
	annotations := pod["metadata"].(map[string]any)["annotations"]
	wantAnnotations := map[string]any{
		ProfileAnnotation: plan.ProfileID, GenerationAnnotation: "7", RevisionAnnotation: "11",
		LaunchPlanAnnotation: plan.LaunchPlanDigest, ProfileDigestAnnotation: plan.ProfileDigest,
		workloaddelivery.ModeAnnotation:            workloaddelivery.ModeKanameJWT,
		workloaddelivery.ConfigMapAnnotation:       plan.DirectDelivery.ConfigMap,
		workloaddelivery.MaterialDigestAnnotation:  plan.DirectDelivery.MaterialDigest,
		workloaddelivery.SubjectAudienceAnnotation: plan.DirectDelivery.SubjectTokenAudience,
	}
	if !reflect.DeepEqual(annotations, wantAnnotations) {
		t.Fatalf("unexpected direct delivery annotations: %v", annotations)
	}
	spec := pod["spec"].(map[string]any)
	volumes := []any{map[string]any{"name": "launcher-bin", "emptyDir": map[string]any{}}}
	if !reflect.DeepEqual(spec["volumes"], volumes) || len(spec["initContainers"].([]any)) != 1 ||
		spec["initContainers"].([]any)[0].(map[string]any)["name"] != carrierName {
		t.Fatalf("unexpected direct delivery launch topology: %v", spec)
	}
	app := spec["containers"].([]any)[0].(map[string]any)
	if len(app["volumeMounts"].([]any)) != 1 ||
		!reflect.DeepEqual(app["args"], []any{"--value-file", "DATABASE_URL=7:/vault/secrets/prepared/database.json", "--value-file",
			"MODE=1:/vault/secrets/prepared/mode.json", "--", "/app", "literal $$(MODE)", "$$$$", ""}) {
		t.Fatalf("unexpected direct delivery application launch: %v", app)
	}
}

func TestRenderSuspensionScalesToZeroAndDeniesLaunch(t *testing.T) {
	cfg, target, plan := directRenderFixture(t)
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	running, err := renderer.Render(t.Context(), cfg.Key, target, plan)
	if err != nil || running.Replicas != 3 {
		t.Fatalf("running Deployment: replicas=%d, err=%v", running.Replicas, err)
	}
	target.Current.Spec.Components[0].Suspended = true
	setSpecDigest(t, target)
	stopped, err := renderer.Render(t.Context(), cfg.Key, target, plan)
	if err != nil || stopped.Replicas != 0 || !bytes.Equal(stopped.Template, running.Template) {
		t.Fatalf("suspension changed the rendered template or missed scale zero: replicas=%d, err=%v", stopped.Replicas, err)
	}
	if launch, err := renderer.RenderApprovedLaunch(t.Context(), cfg.Key, target, plan); launch != nil || err == nil {
		t.Fatal("the suspended declaration still grants Pod launch approval")
	}
	target.Current.Spec.Components[0].Suspended = false
	setSpecDigest(t, target)
	started, err := renderer.Render(t.Context(), cfg.Key, target, plan)
	if err != nil || started.Replicas != running.Replicas || !bytes.Equal(started.Template, running.Template) {
		t.Fatalf("start did not restore the exact configured scale and template: replicas=%d, err=%v", started.Replicas, err)
	}
}

func TestRenderSealsAllFederatedAudiences(t *testing.T) {
	cfg, target, plan := directRenderFixture(t)
	stagedDigest := plan.LaunchPlanDigest
	setFederatedLaunchDigest(t, cfg, plan)
	if plan.LaunchPlanDigest == stagedDigest {
		t.Fatal("staged launch digest was reused for protected federation")
	}
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := renderer.Render(t.Context(), cfg.Key, target, plan); err != nil {
		t.Fatalf("sealed federated plan was rejected: %v", err)
	}
	for _, field := range []struct {
		name string
		edit func(*effectreadback.WorkloadPlan)
	}{
		{"profile", func(p *effectreadback.WorkloadPlan) { p.DirectDelivery.SubjectTokenAudience = "urn:other:profile" }},
		{"federation", func(p *effectreadback.WorkloadPlan) { p.DirectDelivery.FederationTokenAudience = "https://other.test" }},
		{"vault", func(p *effectreadback.WorkloadPlan) { p.VaultAudience = "https://other.test" }},
		{"downgrade", func(p *effectreadback.WorkloadPlan) { p.DirectDelivery.FederationTokenAudience = "" }},
	} {
		t.Run(field.name, func(t *testing.T) {
			modified := *plan
			direct := *plan.DirectDelivery
			modified.DirectDelivery = &direct
			field.edit(&modified)
			if _, err := renderer.Render(t.Context(), cfg.Key, target, &modified); !errors.Is(err, workloadfence.ErrDenied) {
				t.Fatalf("launch digest accepted changed audience: %v", err)
			}
		})
	}
}

func setFederatedLaunchDigest(t *testing.T, cfg Config, plan *effectreadback.WorkloadPlan) {
	t.Helper()
	plan.DirectDelivery.FederationTokenAudience = "https://kaname.test/federation"
	image := cfg.ImageSource.(testImageSource).image
	var err error
	plan.LaunchPlanDigest, err = FederatedLaunchPlanDigest(image, cfg.CarrierImage, plan.Render,
		[]string{"/app", "literal $(MODE)", "$$", ""}, *plan.DirectDelivery, plan.VaultAudience)
	if err != nil {
		t.Fatal(err)
	}
}

func TestDeriveNativeLaunchPlanBeforeMaterialIsSealed(t *testing.T) {
	cfg, target, plan := directRenderFixture(t)
	setFederatedLaunchDigest(t, cfg, plan)
	approved := plan.LaunchPlanDigest
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	input := NativeLaunchInputs{
		Bindings: plan.Bindings, Render: plan.Render, VaultAudience: plan.VaultAudience,
		SubjectTokenAudience:    plan.DirectDelivery.SubjectTokenAudience,
		FederationTokenAudience: plan.DirectDelivery.FederationTokenAudience,
	}
	scope, digest, err := renderer.DeriveNativeLaunchPlan(t.Context(), cfg.Key, target, input)
	if err != nil || scope != plan.Scope || digest != approved {
		t.Fatalf("derived launch scope or digest differs from the matching approval: %v", err)
	}
	plan.LaunchPlanDigest = digest
	if _, err := renderer.Render(t.Context(), cfg.Key, target, plan); err != nil {
		t.Fatalf("renderer refused a sealed plan with the derived digest: %v", err)
	}
	plan.DirectDelivery.MaterialDigest = ""
	if _, err := renderer.Render(t.Context(), cfg.Key, target, plan); !errors.Is(err, workloadfence.ErrDenied) {
		t.Fatalf("renderer accepted missing material: %v", err)
	}

	t.Run("binding version", func(t *testing.T) {
		wrong := input
		wrong.Bindings = slices.Clone(input.Bindings)
		wrong.Bindings[0].Version = "6"
		if _, _, err := renderer.DeriveNativeLaunchPlan(t.Context(), cfg.Key, target, wrong); !errors.Is(err, workloadfence.ErrDenied) {
			t.Fatalf("derivation accepted a binding outside the accepted spec: %v", err)
		}
	})
	t.Run("spec digest", func(t *testing.T) {
		amended := proto.CloneOf(target)
		amended.Current.SpecDigest = testDigest("2")
		if _, _, err := renderer.DeriveNativeLaunchPlan(t.Context(), cfg.Key, amended, input); !errors.Is(err, workloadfence.ErrDenied) {
			t.Fatalf("derivation accepted a revision with a different saved spec digest: %v", err)
		}
	})
	t.Run("OCI reference", func(t *testing.T) {
		wrong := cfg.ImageSource.(testImageSource)
		wrong.image.Reference = "registry.test/other/web@" + testDigest("b")
		cfg := cfg
		cfg.ImageSource = wrong
		renderer, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := renderer.DeriveNativeLaunchPlan(t.Context(), cfg.Key, target, input); !errors.Is(err, workloadfence.ErrUnavailable) {
			t.Fatalf("derivation accepted OCI metadata for another image: %v", err)
		}
	})
}

func TestRenderDirectDeliveryWithoutBindings(t *testing.T) {
	cfg, target, plan := directRenderFixture(t)
	cfg.VaultAgentImage, cfg.VaultAddress, cfg.VaultTLSSecret, cfg.VaultTLSCAFile = "", "", "", ""
	target.Current.Spec.Components[0].Bindings = nil
	setSpecDigest(t, target)
	plan.Bindings, plan.Render = []statusevidence.Binding{}, []effectreadback.WorkloadRenderBinding{}
	image := cfg.ImageSource.(testImageSource).image
	var err error
	plan.LaunchPlanDigest, err = DirectLaunchPlanDigest(image, cfg.CarrierImage, plan.Render, []string{"/app", "literal $(MODE)", "$$", ""})
	if err != nil {
		t.Fatal(err)
	}
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	change, err := renderer.Render(t.Context(), cfg.Key, target, plan)
	if err != nil {
		t.Fatal(err)
	}
	var pod map[string]any
	if err := json.Unmarshal(change.Template, &pod); err != nil {
		t.Fatal(err)
	}
	annotations := pod["metadata"].(map[string]any)["annotations"].(map[string]any)
	for name := range annotations {
		if strings.HasPrefix(name, vaultPrefix) {
			t.Fatalf("rendered a Vault Agent annotation: %s", name)
		}
	}
	if annotations[workloaddelivery.ModeAnnotation] != workloaddelivery.ModeKanameJWT {
		t.Fatal("rendered a different delivery mode")
	}
	app := pod["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(app["args"], []any{"--", "/app", "literal $$(MODE)", "$$$$", ""}) {
		t.Fatalf("unexpected launch arguments: %v", app["args"])
	}
}

func TestRenderRejectsUnapprovedDirectDelivery(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Config, *effectreadback.WorkloadPlan)
	}{
		{"legacy digest", func(cfg *Config, plan *effectreadback.WorkloadPlan) {
			image := cfg.ImageSource.(testImageSource).image
			plan.LaunchPlanDigest, _ = LaunchPlanDigest(image, cfg.CarrierImage, plan.Render, []string{"/app", "literal $(MODE)", "$$", ""})
		}},
		{"legacy mount", func(_ *Config, plan *effectreadback.WorkloadPlan) { plan.VaultAuthMount = "kubernetes" }},
		{"legacy role", func(_ *Config, plan *effectreadback.WorkloadPlan) { plan.VaultRole = "workload" }},
		{"missing material", func(_ *Config, plan *effectreadback.WorkloadPlan) { plan.DirectDelivery.MaterialDigest = "" }},
		{"shared audience", func(_ *Config, plan *effectreadback.WorkloadPlan) {
			plan.DirectDelivery.SubjectTokenAudience = plan.VaultAudience
		}},
		{"missing runtime class", func(cfg *Config, _ *effectreadback.WorkloadPlan) { cfg.RuntimeClassName = "" }},
		{"writable app root", func(cfg *Config, _ *effectreadback.WorkloadPlan) { cfg.ReadOnlyRootFilesystem = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, target, plan := directRenderFixture(t)
			tc.mutate(&cfg, plan)
			renderer, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if change, err := renderer.Render(t.Context(), cfg.Key, target, plan); !errors.Is(err, workloadfence.ErrDenied) || len(change.Template) != 0 {
				t.Fatalf("unapproved direct delivery returned a template of %d bytes and error %v", len(change.Template), err)
			}
		})
	}
}

func TestDirectOnlyRenderer(t *testing.T) {
	cfg, target, direct := directRenderFixture(t)
	cfg.VaultAddress, cfg.VaultAgentImage = "", ""
	if _, err := New(cfg); !errors.Is(err, workloadfence.ErrDenied) {
		t.Fatalf("stock TLS without its Vault Agent returned %v", err)
	}
	cfg.VaultTLSSecret, cfg.VaultTLSCAFile = "", ""
	complete := cfg
	cfg.VaultAddress = "https://vault.test:8200"
	if _, err := New(cfg); !errors.Is(err, workloadfence.ErrDenied) {
		t.Fatalf("stock Vault address without a Vault Agent returned %v", err)
	}
	renderer, err := New(complete)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := renderer.Render(t.Context(), complete.Key, target, direct); err != nil {
		t.Fatal(err)
	}
	_, _, legacy := renderFixture(t)
	if _, err := renderer.Render(t.Context(), complete.Key, target, legacy); !errors.Is(err, workloadfence.ErrDenied) {
		t.Fatalf("legacy render without the stock Vault Agent returned %v", err)
	}
}

func TestRenderRejectsUnapprovedScopeAndInputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Config, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan)
		want   string
	}{
		{"inactive", func(_ *Config, target *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			target.Target.Mode = "pending_barrier"
		}, "active revision"},
		{"tampered spec", func(_ *Config, target *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			target.Current.Spec.Components[0].Replicas = proto.Int32(4)
		}, "saved specification digest"},
		{"other target", func(_ *Config, target *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			target.ProtectedTargets[0].TargetId = "wrong-target"
		}, "protected inventory"},
		{"stale revision", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Scope.SpecRevision--
		}, "does not match the slot"},
		{"namespace replacement", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.NamespaceUID = "wrong-namespace"
		}, "does not match the slot"},
		{"service account replacement", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.ServiceAccountUID = "wrong-sa"
		}, "does not match the slot"},
		{"binding version", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Bindings[0].Version = "6"
		}, "differs from the declaration"},
		{"missing physical version", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Render[0].VaultKVVersion = 0
		}, "outside the supported render profile"},
		{"different approved database KV version", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Render[0].VaultKVVersion++
		}, "approved digest"},
		{"database mapping digest changed with identical coordinates", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Render[0].DatabaseBindingDigest = testDigest("a")
		}, "approved digest"},
		{"database mapping digest removed", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Render[0].DatabaseBindingDigest = ""
		}, "requires a pinned owner mapping"},
		{"configured value claims a database mapping", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Render[1].DatabaseBindingDigest = testDigest("9")
		}, "omit the database binding digest"},
		{"managed path has more than one KV version", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Render[1].VaultKVVersion = 2
		}, "must use KV version 1"},
		{"binding key", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Render[0].Key = "wrong-key"
		}, "differs from the declaration"},
		{"binding traversal", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Render[0].FileName = "../database.json"
		}, "outside the supported render profile"},
		{"binding path changed", func(_ *Config, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			plan.Render[0].VaultDataPath += "/wrong"
		}, "approved digest"},
		{"foreign image metadata", func(cfg *Config, _ *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			image := cfg.ImageSource.(testImageSource).image
			image.Reference = "registry.test/foreign/app@" + image.ManifestDigest
			cfg.ImageSource = testImageSource{image}
		}, "verified OCI launch metadata"},
		{"tampered config bytes", func(cfg *Config, _ *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			image := cfg.ImageSource.(testImageSource).image
			image.Config = []byte(`{"config":{"Entrypoint":["/swapped"]}}`)
			cfg.ImageSource = testImageSource{image}
		}, "valid launcher argv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, target, plan := renderFixture(t)
			tc.mutate(&cfg, target, plan)
			renderer, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			change, err := renderer.Render(t.Context(), cfg.Key, target, plan)
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(change.Template) != 0 {
				t.Fatalf("render returned template size %d and error %v, wanted %q", len(change.Template), err, tc.want)
			}
		})
	}
}

func TestLaunchPlanDigestDistinguishesAdjacentLargeVaultVersions(t *testing.T) {
	cfg, _, plan := renderFixture(t)
	image := cfg.ImageSource.(testImageSource).image
	plan.Render[0].VaultKVVersion = 1 << 53
	first, err := LaunchPlanDigest(image, cfg.CarrierImage, plan.Render, []string{"/app"})
	if err != nil {
		t.Fatal(err)
	}
	plan.Render[0].VaultKVVersion++
	second, err := LaunchPlanDigest(image, cfg.CarrierImage, plan.Render, []string{"/app"})
	if err != nil || first == second {
		t.Fatalf("adjacent Vault versions share a launch digest: %q %q, %v", first, second, err)
	}
}

func TestDeliveryLaunchDigests(t *testing.T) {
	cfg, _, legacy := renderFixture(t)
	_, _, direct := directRenderFixture(t)
	if legacy.LaunchPlanDigest != "sha256:78b2e078a69976b610febd6da2ba91a4b893d0cc76cc04b45264771a1d1c334d" {
		t.Fatalf("database approval digest changed: %s", legacy.LaunchPlanDigest)
	}
	if direct.LaunchPlanDigest != "sha256:fb80e308bb26dc5b504a378a4c5f2d756e3d1ea8e522e8392c4cd49f022b54bb" {
		t.Fatalf("direct database approval digest changed: %s", direct.LaunchPlanDigest)
	}
	managed := []effectreadback.WorkloadRenderBinding{
		legacy.Render[1],
		effectreadback.NewWorkloadRenderBinding("TOKEN", "iori/data/secret/token/1", 1, "token", "token.json"),
	}
	image := cfg.ImageSource.(testImageSource).image
	argv := []string{"/app", "literal $(MODE)", "$$", ""}
	if got, err := LaunchPlanDigest(image, cfg.CarrierImage, managed, argv); err != nil ||
		got != "sha256:bd19fbf20bb93f720a75f67a61dfbbaf0bc3f1262169864a49b86234b28db3b6" {
		t.Fatalf("managed approval digest = %s, %v", got, err)
	}
	if got, err := DirectLaunchPlanDigest(image, cfg.CarrierImage, managed, argv); err != nil ||
		got != "sha256:390ae998d9831deb8aa5d1ce494fb3cf16622d2bc673d72534ff71688671e3f7" {
		t.Fatalf("direct managed approval digest = %s, %v", got, err)
	}
}

func TestRenderWorkerEmptyArgsAndManagedRoute(t *testing.T) {
	cfg, target, plan := renderFixture(t)
	component := target.Current.Spec.Components[0]
	component.Route = &ioriv1.ExternalRef{Id: "route-1", Version: "1"}
	setSpecDigest(t, target)
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := renderer.Render(t.Context(), cfg.Key, target, plan); !errors.Is(err, workloadfence.ErrDenied) ||
		!strings.Contains(err.Error(), "two-slot traffic") {
		t.Fatalf("unsupported managed route got %v", err)
	}
	component.Route, component.ContainerPort, component.ReadinessProbe, component.Bindings = nil, nil, nil, nil
	component.Kind = "worker"
	component.Args = &ioriv1.StringValues{Values: []string{}}
	setSpecDigest(t, target)
	plan.Bindings, plan.Render = nil, nil
	plan.LaunchPlanDigest, err = LaunchPlanDigest(cfg.ImageSource.(testImageSource).image, cfg.CarrierImage, nil, []string{"/app"})
	if err != nil {
		t.Fatal(err)
	}
	change, err := renderer.Render(t.Context(), cfg.Key, target, plan)
	if err != nil || !bytes.Contains(change.Template, []byte(`"args":["--","/app"]`)) || bytes.Contains(change.Template, []byte(`"readinessProbe"`)) {
		t.Fatalf("worker empty args returned %v with unexpected template", err)
	}
}

func TestRenderPinnedManagedRoute(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*ioriv1.ControllerTarget, *effectreadback.WorkloadPlan)
		want   string
	}{
		{name: "matching live web"},
		{name: "other route", want: "live web route", mutate: func(target *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			target.Current.Spec.Components[0].Route.Id = "route-2"
		}},
		{name: "other route version", want: "live web route", mutate: func(target *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			target.Current.Spec.Components[0].Route.Version = "2"
		}},
		{name: "web without route", want: "live web route", mutate: func(target *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			target.Current.Spec.Components[0].Route = nil
		}},
		{name: "worker without route", want: "live web route", mutate: func(target *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			component := target.Current.Spec.Components[0]
			component.Kind, component.Route, component.ContainerPort, component.ReadinessProbe = "worker", nil, nil, nil
		}},
		{name: "route absent from protected inventory", want: "protected inventory", mutate: func(target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) {
			setRenderRouteTarget(target, plan, "foreign-target")
		}},
		{name: "route in open retirement", want: "open retirement", mutate: func(target *ioriv1.ControllerTarget, _ *effectreadback.WorkloadPlan) {
			target.RouteRetirements = []*ioriv1.RouteRetirement{{Ref: &ioriv1.ExternalRef{Id: "route-1", Version: "1"}, RemovedAtRevision: 10}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, target, plan := renderFixture(t)
			route := routeledger.Scope{InstallationID: cfg.Key.InstallationID, Address: cfg.Key.Address,
				TargetID: "route-target", RouteID: "route-1", RouteVersion: "1"}
			cfg.ManagedRoute = &route
			target.Current.Spec.Components[0].Route = &ioriv1.ExternalRef{Id: route.RouteID, Version: route.RouteVersion}
			setRenderRouteTarget(target, plan, route.TargetID)
			if tc.mutate != nil {
				tc.mutate(target, plan)
			}
			setSpecDigest(t, target)
			renderer, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			route.RouteID = "foreign-after-construction"
			change, err := renderer.Render(t.Context(), cfg.Key, target, plan)
			if tc.want == "" {
				if err != nil || len(change.Template) == 0 || change.Replicas != 3 {
					t.Fatalf("matching route returned %+v, %v", change, err)
				}
			} else if !errors.Is(err, workloadfence.ErrDenied) || !strings.Contains(err.Error(), tc.want) || len(change.Template) != 0 {
				t.Fatalf("unexpected render for %s, template size %d, error %v", tc.name, len(change.Template), err)
			}
		})
	}
}

func setRenderRouteTarget(target *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan, targetID string) {
	route := store.FenceTarget{Kind: "routes", TargetID: targetID}
	_, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{route, plan.Target})
	target.ProtectedTargets = []*ioriv1.FenceTarget{{Kind: route.Kind, TargetId: route.TargetID}, {Kind: plan.Target.Kind, TargetId: plan.Target.TargetID}}
	target.ProtectedTargetsDigest, plan.Scope.ProtectedTargetsDigest = digest, digest
}

func verifyStructuralAdmission(t *testing.T, cfg Config, pod map[string]any) {
	t.Helper()
	handler, err := launchadmission.New(launchadmission.Config{
		Namespaces: []string{cfg.Object.Namespace}, CarrierImage: cfg.CarrierImage, VaultAgentImage: cfg.VaultAgentImage,
	})
	if err != nil {
		t.Fatal(err)
	}
	pod["apiVersion"], pod["kind"] = "v1", "Pod"
	pod["metadata"].(map[string]any)["namespace"] = cfg.Object.Namespace
	data, err := json.Marshal(map[string]any{
		"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
		"request": map[string]any{
			"uid": "fixture", "kind": map[string]any{"version": "v1", "kind": "Pod"},
			"resource":  map[string]any{"version": "v1", "resource": "pods"},
			"operation": "CREATE", "namespace": cfg.Object.Namespace, "object": pod,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(data))
	request.Header.Set("Content-Type", "application/json")
	reply := httptest.NewRecorder()
	handler.ServeHTTP(reply, request)
	if reply.Code != http.StatusOK || !bytes.Contains(reply.Body.Bytes(), []byte(`"allowed":true`)) {
		t.Fatalf("installed structural webhook rejected the pre-Injector template: %s", reply.Body.String())
	}
}

type testImageSource struct{ image registry.LaunchImage }

func (s testImageSource) ReadLaunchImage(context.Context, string, string) (registry.LaunchImage, error) {
	return s.image, nil
}

func testDigest(fill string) string { return "sha256:" + strings.Repeat(fill, 64) }

type observedImageSource struct {
	image registry.LaunchImage
	reads int
}

func (s *observedImageSource) ReadLaunchImage(_ context.Context, reference, platform string) (registry.LaunchImage, error) {
	s.reads++
	return s.image, nil
}

func TestOrdinaryRuntimeImageConfigurationIsPinnedToEachManifest(t *testing.T) {
	config := []byte(`{"architecture":"amd64","os":"linux"}`)
	meta := registry.LaunchImage{Reference: "example.com/system/carrier@" + testDigest("1"),
		Platform: platform, ManifestDigest: testDigest("1"), Config: config, ConfigDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(config))}
	source := &observedImageSource{image: meta}
	renderer := &Renderer{config: Config{ImageSource: source, CarrierImage: meta.Reference}}
	a := &ApprovedLaunch{repository: "example.com/app", manifest: testDigest("2"), config: testDigest("3"), carrier: meta.Reference}
	verify := renderer.ConfigVerifier(t.Context(), a)
	app := a.repository + "@" + a.manifest
	if !verify(app, a.config) || verify(app, meta.ConfigDigest) || verify("other.example/"+meta.Reference, meta.ConfigDigest) ||
		verify(meta.Reference, "invalid") || source.reads != 0 {
		t.Fatal("application proof or foreign reference caused an untrusted lookup")
	}
	if !verify(meta.Reference, meta.ConfigDigest) || !verify(meta.Reference, meta.ConfigDigest) ||
		verify(meta.Reference, a.config) || source.reads != 1 {
		t.Fatal("carrier proof must bind both init containers to one verified descriptor per observation")
	}
	for _, alter := range []func(*registry.LaunchImage){
		func(x *registry.LaunchImage) { x.Config = []byte("altered") },
		func(x *registry.LaunchImage) { x.Platform = "linux/arm64" },
		func(x *registry.LaunchImage) { x.ManifestDigest = a.manifest },
		func(x *registry.LaunchImage) { x.Reference = app },
	} {
		source.image = meta
		alter(&source.image)
		if renderer.ConfigVerifier(t.Context(), a)(meta.Reference, meta.ConfigDigest) {
			t.Fatal("new observation accepted a stale or mismatched carrier descriptor")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if renderer.ConfigVerifier(ctx, a)(app, a.config) {
		t.Fatal("expired observation accepted an image")
	}
}

func directRenderFixture(t *testing.T) (Config, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) {
	t.Helper()
	cfg, target, plan := renderFixture(t)
	cfg.ReadOnlyRootFilesystem = true
	plan.VaultAuthMount, plan.VaultRole = "", ""
	plan.DirectDelivery = &effectreadback.DirectDeliveryPlan{
		ConfigMap: "web-blue.11", MaterialDigest: testDigest("f"), SubjectTokenAudience: "urn:kaname:iori:workload",
	}
	image := cfg.ImageSource.(testImageSource).image
	var err error
	plan.LaunchPlanDigest, err = DirectLaunchPlanDigest(image, cfg.CarrierImage, plan.Render, []string{"/app", "literal $(MODE)", "$$", ""})
	if err != nil {
		t.Fatal(err)
	}
	return cfg, target, plan
}

func renderFixture(t *testing.T) (Config, *ioriv1.ControllerTarget, *effectreadback.WorkloadPlan) {
	t.Helper()
	address := store.Address{
		AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg",
		ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg",
	}
	image := registry.LaunchImage{
		Reference: "registry.test/services/web@" + testDigest("b"), Platform: "linux/amd64", ManifestDigest: testDigest("a"),
		Config: []byte(`{"config":{"Entrypoint":["/app"],"Cmd":["literal $(MODE)","$$",""]}}`),
	}
	image.ConfigDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(image.Config))
	cfg := Config{
		Key:         workloadfence.Key{InstallationID: "test", OwnerID: "owner", Address: address, TargetID: "slot-blue"},
		Object:      workloadfence.Object{Namespace: address.AccountID, NamespaceUID: "namespace-uid", ClusterID: "cluster-a", Name: "test-web-blue", UID: "slot-uid"},
		ComponentID: "test-web", ServiceAccountUID: "app-sa-uid", ImageSource: testImageSource{image},
		CarrierImage: "registry.test/platform/launcher@" + testDigest("c"), VaultAgentImage: "registry.test/platform/vault@" + testDigest("d"),
		VaultAddress: "https://vault.test:8200", VaultTLSSecret: "vault-ca", VaultTLSCAFile: "vault-ca.pem", RuntimeClassName: "restricted",
		Labels: map[string]string{"app": "test-web", "slot": "blue"}, RunAsUser: 10001, RunAsGroup: 10002,
	}
	resolvedTarget := store.FenceTarget{Kind: "workloads", TargetID: cfg.Key.TargetID}
	_, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{resolvedTarget})
	target := &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{
			Address: &ioriv1.EnvironmentAddress{
				AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID,
			},
			Mode: "active", Generation: 7, Revision: proto.Int64(11),
		},
		PlanState: "usable", ProtectedTargetsDigest: digest,
		ProtectedTargets: []*ioriv1.FenceTarget{{Kind: resolvedTarget.Kind, TargetId: resolvedTarget.TargetID}},
		Current: &ioriv1.SpecSnapshot{Revision: 11, NormalizationVersion: spec.Version3, Spec: &ioriv1.ApplicationSpec{
			SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
				ComponentId: cfg.ComponentID, Image: image.Reference, Kind: "web", Replicas: proto.Int32(3), ContainerPort: proto.Int32(8081),
				ReadinessProbe: &ioriv1.Probe{Path: "/ready", Port: 8081},
				Bindings: []*ioriv1.EnvBinding{
					{Kind: "config", EnvName: "MODE", Ref: &ioriv1.ExternalRef{Id: "icf-0123456789abcdefg", Version: "2"}, Key: "mode"},
					{Kind: "database", EnvName: "DATABASE_URL", Ref: &ioriv1.ExternalRef{Id: "db-example", Version: "5"}, Key: "url"},
				},
			}},
		}},
	}
	setSpecDigest(t, target)
	plan := &effectreadback.WorkloadPlan{
		Scope:  statusevidence.Scope{Address: address, AssignmentGeneration: 7, SpecRevision: 11, ProtectedTargetsDigest: digest},
		Target: resolvedTarget, ComponentID: cfg.ComponentID, ProfileID: "profile-11",
		ClusterID: cfg.Object.ClusterID, NamespaceUID: cfg.Object.NamespaceUID, ServiceAccountUID: cfg.ServiceAccountUID,
		VaultAuthMount: "kubernetes-cluster", VaultRole: "workload-11", VaultAudience: "urn:iori:vault:profile-11", ProfileDigest: testDigest("e"),
		Bindings: []statusevidence.Binding{
			{Kind: "database", ID: "db-example", Version: "5", Slot: "DATABASE_URL"},
			{Kind: "config", ID: "icf-0123456789abcdefg", Version: "2", Slot: "MODE"},
		},
		Render: []effectreadback.WorkloadRenderBinding{
			{Slot: "DATABASE_URL", EnvName: "DATABASE_URL", Key: "url", FileName: "database.json", VaultDataPath: "iori/data/database/db-example/5", VaultKVVersion: 7, DatabaseBindingDigest: testDigest("9")},
			{Slot: "MODE", EnvName: "MODE", Key: "mode", FileName: "mode.json", VaultDataPath: "iori/data/config/mode/2", VaultKVVersion: 1},
		},
	}
	var err error
	plan.LaunchPlanDigest, err = LaunchPlanDigest(image, cfg.CarrierImage, plan.Render, []string{"/app", "literal $(MODE)", "$$", ""})
	if err != nil {
		t.Fatal(err)
	}
	return cfg, target, plan
}

func setSpecDigest(t *testing.T, target *ioriv1.ControllerTarget) {
	t.Helper()
	normalized, err := spec.NormalizeV1(target.Current.Spec, target.Current.NormalizationVersion)
	if err != nil {
		t.Fatal(err)
	}
	target.Current.SpecDigest = normalized.Digest
}
