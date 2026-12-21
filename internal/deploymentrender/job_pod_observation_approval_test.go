// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestJobPodObservationApprovalMatchesDirectVerification(t *testing.T) {
	for _, mode := range []string{"ordinary", "migration"} {
		t.Run(mode, func(t *testing.T) {
			launch, pod := jobPodObservationFixture(t, mode == "migration")
			approval, err := launch.PodObservationApproval()
			if err != nil {
				t.Fatal(err)
			}
			wire := marshalJobObservationFixture(t, approval)
			var observation PodObservationApproval
			if err := json.Unmarshal(wire, &observation); err != nil {
				t.Fatal(err)
			}
			direct := launch.DirectApproval()
			if !observation.ValidForJob(direct.Namespace, direct.ServiceAccount, direct.Job.Name) ||
				observation.ValidForJob("other", direct.ServiceAccount, direct.Job.Name) ||
				observation.ValidForJob(direct.Namespace, "iap-00000000000000001", direct.Job.Name) ||
				observation.ValidForJob(direct.Namespace, direct.ServiceAccount, "iori-job-"+strings.Repeat("a", 52)) ||
				observation.ValidFor(direct.Namespace, direct.ServiceAccount, direct.ApplicationImage) ||
				observation.CarrierImage() != launch.pod.carrier {
				t.Fatal("serialized Job approval did not bind the selected workload and carrier")
			}
			if _, err := launch.pod.PodObservationApproval(); err == nil {
				t.Fatal("a Job launch produced a Deployment approval")
			}
			deployment, _ := podObservationFixture(t)
			if approval := roundTripPodObservationApproval(t, deployment); approval.ValidForJob(direct.Namespace, direct.ServiceAccount, direct.Job.Name) {
				t.Fatal("a Deployment approval matched a Job")
			}

			check := func(t *testing.T, raw []byte, accepted bool) {
				t.Helper()
				directErr, observationErr := launch.VerifyPod(raw), observation.VerifyPod(raw)
				if accepted {
					if directErr != nil || observationErr != nil {
						t.Fatalf("direct: %v, serialized: %v", directErr, observationErr)
					}
				} else if !errors.Is(directErr, jobledger.ErrDenied) || !errors.Is(observationErr, jobledger.ErrDenied) {
					t.Fatalf("expected both paths to deny the Job Pod, direct: %v, serialized: %v", directErr, observationErr)
				}
			}
			check(t, marshalJobObservationFixture(t, pod), false)
			mutateApprovedDelivery(t, pod, launch.pod)
			base := marshalJobObservationFixture(t, pod)
			check(t, base, true)

			for _, tc := range []struct {
				name     string
				accepted bool
				change   func(metadata, spec, owner map[string]any)
			}{
				{"controller-added label", true, func(meta, _, _ map[string]any) {
					meta["labels"].(map[string]any)["batch.kubernetes.io/job-name"] = direct.Job.Name
				}},
				{"allocated UID checked by caller", true, func(_, _, owner map[string]any) {
					owner["uid"] = "f4cfb4ed-7c6c-48e7-833f-31f28bb1fbb2"
				}},
				{"missing approved empty label", false, func(meta, _, _ map[string]any) {
					delete(meta["labels"].(map[string]any), "empty")
				}},
				{"other approved label value", false, func(meta, _, _ map[string]any) {
					meta["labels"].(map[string]any)["slot"] = "green"
				}},
				{"other controlling owner name", false, func(_, _, owner map[string]any) {
					owner["name"] = "iori-job-" + strings.Repeat("a", 52)
				}},
				{"other controlling owner kind", false, func(_, _, owner map[string]any) { owner["kind"] = "ReplicaSet" }},
				{"other controlling owner API version", false, func(_, _, owner map[string]any) { owner["apiVersion"] = "batch/v1beta1" }},
				{"invalid controlling owner UID", false, func(_, _, owner map[string]any) { owner["uid"] = "invalid" }},
				{"Pod UID used as owner UID", false, func(meta, _, owner map[string]any) { owner["uid"] = meta["uid"] }},
				{"two controlling owners", false, func(meta, _, owner map[string]any) {
					meta["ownerReferences"] = []any{owner, owner}
				}},
				{"different restart policy", false, func(_, spec, _ map[string]any) { spec["restartPolicy"] = "OnFailure" }},
				{"missing Job preparation annotation", false, func(meta, _, _ map[string]any) {
					delete(meta["annotations"].(map[string]any), workloaddelivery.DurableJobPrepareAnnotation)
				}},
				{"missing durable installer arguments", false, func(_, spec, _ map[string]any) {
					init := spec["initContainers"].([]any)[0].(map[string]any)
					init["args"] = []string{"--install"}
				}},
				{"different application arguments", false, func(_, spec, _ map[string]any) {
					app := spec["containers"].([]any)[0].(map[string]any)
					args := app["args"].([]any)
					args[len(args)-1] = "different private value"
				}},
				{"different delivery file arguments", false, func(_, spec, _ map[string]any) {
					app := spec["containers"].([]any)[0].(map[string]any)
					args := app["args"].([]any)
					index := 1
					if mode == "migration" {
						index = slices.Index(args, any(migrationValueArgument(workloaddelivery.MigrationDatabaseURLEnv, workloaddelivery.MigrationDatabaseURLFile)))
					}
					args[index] = "DIFFERENT=1:" + workloaddelivery.OutputDirectory + "/other"
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var modified map[string]any
					if err := json.Unmarshal(base, &modified); err != nil {
						t.Fatal(err)
					}
					meta := modified["metadata"].(map[string]any)
					tc.change(meta, modified["spec"].(map[string]any), meta["ownerReferences"].([]any)[0].(map[string]any))
					check(t, marshalJobObservationFixture(t, modified), tc.accepted)
				})
			}
		})
	}
}

func TestJobPodObservationApprovalRejectsFieldsOutsideItsWireSchema(t *testing.T) {
	launch, _ := jobPodObservationFixture(t, true)
	approval, err := launch.PodObservationApproval()
	if err != nil {
		t.Fatal(err)
	}
	wire := marshalJobObservationFixture(t, approval)
	if len(wire) > maxPodObservationApprovalBytes {
		t.Fatal("Job approval exceeds the transport budget")
	}
	for _, value := range []string{`"args"`, `"applicationArgs"`, `"command"`, `"template"`, `"securityContext"`,
		"literal $$(MODE)", "--value-file", "/vault/secrets/prepared/", "iori/data/", workloaddelivery.MigrationDatabaseURLFile,
		"f4cfb4ed-7c6c-48e7-833f-31f28bb1fbb1", "f4cfb4ed-7c6c-48e7-833f-31f28bb1fbb3"} {
		if bytes.Contains(wire, []byte(value)) {
			t.Fatalf("wire includes private data %q", value)
		}
	}
	for _, tc := range []struct{ name, before, after string }{
		{"raw template", `"version":1`, `"version":1,"template":{}`},
		{"arguments", `"direct":{`, `"direct":{"applicationArgs":["private"],`},
		{"bearer", `"job":{`, `"job":{"bearer":"private",`},
		{"owner UID", `"job":{`, `"job":{"jobUid":"f4cfb4ed-7c6c-48e7-833f-31f28bb1fbb1",`},
		{"duplicate job name", `"job":{`, `"job":{"name":"duplicate",`},
		{"mis-cased job", `"job":{`, `"Job":{`},
		{"invalid job name", launch.Plan.Slot.Name, "ordinary-job"},
		{"invalid creator", launch.DirectApproval().Job.Creator, "system:anonymous"},
		{"oversize", approval.wire.ArgsDigest, strings.Repeat("a", maxPodObservationApprovalBytes)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tampered := strings.Replace(string(wire), tc.before, tc.after, 1)
			var decoded PodObservationApproval
			if tampered == string(wire) || json.Unmarshal([]byte(tampered), &decoded) == nil {
				t.Fatal("accepted a Job Pod observation approval outside the wire schema")
			}
		})
	}
}

func jobPodObservationFixture(t *testing.T, migration bool) (*ApprovedJobLaunch, map[string]any) {
	t.Helper()
	cfg, query, input := jobRenderFixture(t)
	cfg.Labels["empty"] = ""
	if migration {
		component := query.Current.Spec.Components[0]
		component.DatabaseMigration = &ioriv1.JobDatabaseMigration{
			EnvironmentId: "ien-0123456789abcdefh", RequestId: "postgres", RegisteredVersion: "initial-1796389931234567",
		}
		component.Bindings = slices.DeleteFunc(component.Bindings, func(binding *ioriv1.EnvBinding) bool { return binding.Kind == "database" })
		plan := input.Workload
		plan.Bindings, plan.Render = plan.Bindings[1:], plan.Render[1:]
		plan.DirectDelivery.JobMigration = workloaddelivery.JobMigrationSelection{
			DecisionID: "f4cfb4ed-7c6c-48e7-833f-31f28bb1fbb3", ApprovalDigest: testDigest("6"),
		}
		setJobRenderSnapshot(t, &query)
		input.DefinitionDigest = query.DefinitionDigest
		image := cfg.ImageSource.(testImageSource).image
		argv, err := registry.ResolveOCIArgv(image.Config, image.ConfigDigest, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		plan.LaunchPlanDigest, err = ProtectedJobLaunchPlanDigest(query, image, cfg.CarrierImage, plan.Render, argv, *plan.DirectDelivery, plan.VaultAudience)
		if err != nil {
			t.Fatal(err)
		}
	}
	renderer, err := NewJobRenderer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := renderer.Prepare(t.Context(), query, input)
	if err != nil {
		t.Fatal(err)
	}
	input.ChangeDigest = prepared.ChangeDigest
	launch, err := renderer.Render(t.Context(), query, input)
	if err != nil {
		t.Fatal(err)
	}
	if migration && !hasMigrationLaunchArguments(launch.DirectApproval().ApplicationArgs) {
		t.Fatal("fixture did not render approved migration arguments")
	}
	var pod map[string]any
	if err := json.Unmarshal(launch.Plan.PodTemplate, &pod); err != nil {
		t.Fatal(err)
	}
	pod["apiVersion"], pod["kind"] = "v1", "Pod"
	meta := pod["metadata"].(map[string]any)
	meta["namespace"], meta["name"], meta["uid"] = launch.Plan.Slot.Namespace, "once-pod", "91d5417b-6303-440c-a2af-000000000001"
	meta["ownerReferences"] = []any{map[string]any{
		"apiVersion": "batch/v1", "kind": "Job", "name": launch.Plan.Slot.Name, "uid": "f4cfb4ed-7c6c-48e7-833f-31f28bb1fbb1", "controller": true,
	}}
	return launch, pod
}

func marshalJobObservationFixture(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
