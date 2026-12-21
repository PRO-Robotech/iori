// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestPodObservationApprovalRejectsFieldsOutsideItsWireSchema(t *testing.T) {
	launch, _ := podObservationFixture(t)
	observation := roundTripPodObservationApproval(t, launch)
	direct := launch.direct
	if !observation.ValidFor(direct.Namespace, direct.ServiceAccount, direct.ApplicationImage) ||
		observation.ValidFor("other", direct.ServiceAccount, direct.ApplicationImage) ||
		observation.ValidFor(direct.Namespace, "iap-00000000000000001", direct.ApplicationImage) ||
		observation.ValidFor(direct.Namespace, direct.ServiceAccount, launch.carrier) ||
		observation.CarrierImage() != launch.carrier {
		t.Fatal("serialized approval did not bind the selected workload and carrier")
	}
	body, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, before, after string }{
		{"unexpected template", `"version":1`, `"version":1,"template":{}`},
		{"duplicate version", `"version":1`, `"version":1,"version":1`},
		{"mis-cased version", `"version":1`, `"Version":1`},
		{"unknown version", `"version":1`, `"version":2`},
		{"arguments", `"direct":{`, `"direct":{"applicationArgs":["private"],`},
		{"job", `"direct":{`, `"direct":{"job":{},`},
		{"missing digest", observation.wire.ArgsDigest, ""},
		{"oversize", observation.wire.ArgsDigest, strings.Repeat("a", maxPodObservationApprovalBytes)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var invalid PodObservationApproval
			if json.Unmarshal([]byte(strings.Replace(string(body), tc.before, tc.after, 1)), &invalid) == nil {
				t.Fatal("accepted a Pod observation approval outside the wire schema")
			}
		})
	}
}

func TestPodObservationApprovalMatchesDirectVerification(t *testing.T) {
	launch, pod := podObservationFixture(t)
	observation := roundTripPodObservationApproval(t, launch)
	check := func(t *testing.T, pod map[string]any, accepted bool) {
		t.Helper()
		raw, err := json.Marshal(pod)
		if err != nil {
			t.Fatal(err)
		}
		directErr, observationErr := launch.VerifyPod(raw), observation.VerifyPod(raw)
		if (directErr == nil) != accepted || (observationErr == nil) != accepted {
			t.Fatalf("expected acceptance %t, direct verifier: %v, serialized approval: %v", accepted, directErr, observationErr)
		}
	}
	check(t, pod, false)
	mutateApprovedDelivery(t, pod, launch)
	check(t, pod, true)
	base, err := json.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		accepted bool
		change   func(context, app map[string]any)
	}{
		{"pending with RuntimeClass constraint and API defaults", true, func(pod, app map[string]any) {
			pod["status"] = map[string]any{"phase": "Pending"}
			pod["metadata"].(map[string]any)["labels"] = map[string]string{"pod-template-hash": "added-by-kubernetes"}
			pod["spec"].(map[string]any)["nodeSelector"].(map[string]any)["runtime.iori.example/guarded"] = "true"
			app["readinessProbe"].(map[string]any)["successThreshold"] = float64(1)
		}},
		{"other argv", false, func(_, app map[string]any) {
			app["args"].([]any)[1] = "DATABASE_URL=8:/vault/secrets/prepared/database.json"
		}},
		{"other command", false, func(_, app map[string]any) { app["command"] = []string{"/other"} }},
		{"extra env", false, func(_, app map[string]any) { app["env"] = []any{map[string]any{"name": "UNAPPROVED"}} }},
		{"other probe", false, func(_, app map[string]any) { app["readinessProbe"].(map[string]any)["successThreshold"] = float64(2) }},
		{"other port", false, func(_, app map[string]any) { app["ports"].([]any)[0].(map[string]any)["containerPort"] = 8082 }},
		{"other Pod security context", false, func(pod, _ map[string]any) {
			pod["spec"].(map[string]any)["securityContext"].(map[string]any)["fsGroup"] = 20000
		}},
		{"other application security context", false, func(_, app map[string]any) {
			app["securityContext"].(map[string]any)["readOnlyRootFilesystem"] = false
		}},
		{"other platform", false, func(pod, _ map[string]any) {
			pod["spec"].(map[string]any)["nodeSelector"].(map[string]any)["kubernetes.io/arch"] = "arm64"
		}},
		{"removed delivery mode", false, func(pod, _ map[string]any) {
			delete(pod["metadata"].(map[string]any)["annotations"].(map[string]any), workloaddelivery.ModeAnnotation)
		}},
		{"extra database network label", false, func(pod, _ map[string]any) {
			pod["metadata"].(map[string]any)["labels"].(map[string]any)[workloaddelivery.DatabaseNetworkLabel] = strings.Repeat("a", 48)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var modified map[string]any
			if err := json.Unmarshal(base, &modified); err != nil {
				t.Fatal(err)
			}
			spec := modified["spec"].(map[string]any)
			tc.change(modified, spec["containers"].([]any)[0].(map[string]any))
			check(t, modified, tc.accepted)
		})
	}
}

func podObservationFixture(t *testing.T) (*ApprovedLaunch, map[string]any) {
	t.Helper()
	cfg, target, plan := renderFixture(t)
	renderer, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	change, launch, err := renderer.RenderBaselineLaunch(t.Context(), cfg.Key, target, plan)
	if err != nil {
		t.Fatal(err)
	}
	var pod map[string]any
	if err := json.Unmarshal(change.Template, &pod); err != nil {
		t.Fatal(err)
	}
	pod["apiVersion"], pod["kind"] = "v1", "Pod"
	pod["metadata"].(map[string]any)["namespace"] = cfg.Object.Namespace
	return launch, pod
}

func roundTripPodObservationApproval(t *testing.T, launch *ApprovedLaunch) PodObservationApproval {
	t.Helper()
	approval, err := launch.PodObservationApproval()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(approval)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 16<<10 {
		t.Fatal("Pod observation approval exceeded the transport budget")
	}
	for _, field := range []string{`"args"`, `"applicationArgs"`, `"command"`, `"template"`, `"job"`, `"securityContext"`,
		"/opt/iori-launch-bin/iori-launch", "--value-file", "/vault/secrets/prepared/database.json", "literal $$(MODE)", "iori/data/database/"} {
		if bytes.Contains(raw, []byte(field)) {
			t.Fatal("serialized approval included private arguments or raw Pod shape")
		}
	}
	var decoded PodObservationApproval
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}
