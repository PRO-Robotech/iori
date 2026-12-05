// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/statusevidence"
)

const (
	payloadTestImage   = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	payloadTestRuntime = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	payloadTestPlan    = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	payloadTestApply   = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	payloadTestBackend = `{"clusterId":"cluster-1","namespaceUid":"ns-1","podUid":"pod-1"}`
)

func TestDecodeInstancesPayload(t *testing.T) {
	raw := `{
		"clusterId":"cluster-1","namespaceUid":"ns-1","resourceVersion":"list-version",
		"slotEpoch":"17",
		"instances":[{
			"instanceId":"pod-1","podUid":"pod-1","podResourceVersion":"pod-version",
			"workloadUid":"deployment-1","nodeUid":"node-1","containerId":"containerd://container-1",
			"runtimeStateVersion":"runtime-version","generation":"3","revision":"4","ready":false,
			"imageDigest":"` + payloadTestImage + `","runtimeImageDigest":"` + payloadTestRuntime + `",
			"platform":{"os":"linux","architecture":"amd64","variant":""},
			"appliedFingerprint":"` + payloadTestApply + `","launchPlanDigest":"` + payloadTestPlan + `",
			"profileId":"profile-1","bindings":[{"kind":"config","id":"icf-0123456789abcdefg","version":"7","slot":"LOG_LEVEL"}]
		}]
	}`
	item := statusevidence.ReadItem{Kind: statusevidence.KindInstances, ComponentID: "web", InstanceIDs: []string{"pod-1"}}
	var out statusevidence.ReadEvidence
	if err := decodeData(json.RawMessage(raw), item, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Instances) != 1 || out.SlotEpoch != 17 {
		t.Fatalf("instances = %+v, slot epoch = %d", out.Instances, out.SlotEpoch)
	}
	instance := out.Instances[0]
	if instance.Ready || instance.WorkloadUID != "deployment-1" || !instance.RuntimeImageVerified || instance.RuntimeImageDigest != payloadTestRuntime ||
		instance.Backend != (statusevidence.Backend{ClusterID: "cluster-1", NamespaceUID: "ns-1", PodUID: "pod-1"}) ||
		instance.Generation != 3 || instance.Revision != 4 || len(instance.Bindings) != 1 || instance.Bindings[0].Version != "7" {
		t.Fatalf("instance = %+v", instance)
	}
	assertInvalidPayloadEdits(t, raw, item, out, []payloadEdit{
		{"numeric slot epoch", `"slotEpoch":"17"`, `"slotEpoch":17`},
		{"zero slot epoch", `"slotEpoch":"17"`, `"slotEpoch":"0"`},
		{"negative slot epoch", `"slotEpoch":"17"`, `"slotEpoch":"-1"`},
		{"non-canonical slot epoch", `"slotEpoch":"17"`, `"slotEpoch":"017"`},
		{"out-of-range slot epoch", `"slotEpoch":"17"`, `"slotEpoch":"9223372036854775808"`},
		{"null slot epoch", `"slotEpoch":"17"`, `"slotEpoch":null`},
		{"missing readiness", `"ready":false,`, ``},
		{"missing collection version", `,"resourceVersion":"list-version"`, ``},
		{"numeric generation", `"generation":"3"`, `"generation":3`},
		{"missing variant", `,"variant":""`, ``},
		{"missing runtime metadata", `"runtimeStateVersion":"runtime-version",`, ``},
		{"wrong requested instance", `"instanceId":"pod-1"`, `"instanceId":"pod-2"`},
		{"wrong Pod UID", `"podUid":"pod-1"`, `"podUid":"pod-2"`},
		{"missing workload UID", `"workloadUid":"deployment-1",`, ``},
		{"invalid workload UID", `"workloadUid":"deployment-1"`, `"workloadUid":"foreign/deployment"`},
		{"unverified workload profile", `"profileId":"profile-1",`, ``},
		{"invalid Vault version", `"version":"7"`, `"version":"07"`},
		{"unknown nested key", `"variant":""`, `"variant":"","unexpected":true`},
		{"duplicate nested key", `"variant":""`, `"variant":"","variant":""`},
		{"null nested key", `"variant":""`, `"variant":null`},
	})
	legacy := strings.Replace(raw, `"slotEpoch":"17",`, "", 1)
	if err := decodeData(json.RawMessage(legacy), item, &out); err != nil || out.SlotEpoch != 0 {
		t.Fatalf("legacy instances slot epoch = %d, error = %v", out.SlotEpoch, err)
	}
}

func TestDecodeRoutePayload(t *testing.T) {
	raw := `{
		"ref":{"id":"public~site","version":"1.0"},"componentId":"web","endpoint":"https://web.example.org/",
		"edgeConfigVersion":"edge-2","installedFence":{"generation":"3","revision":"4"},
		"destinations":[{
			"destinationId":"edge-1","accepting":true,"inFlight":0,"backend":` + payloadTestBackend + `,
			"instance":{"instanceId":"pod-1","generation":"3","revision":"4","imageDigest":"` + payloadTestImage + `",
			"runtimeImageDigest":"` + payloadTestRuntime + `","appliedFingerprint":"` + payloadTestApply + `"}
		}],
		"probe":{"probeRequestId":"probe-1","destinationSnapshotId":"snapshot-1","edgeConfigVersion":"edge-2",
			"backend":` + payloadTestBackend + `,"startedAt":"2026-12-03T22:00:00.000000001Z",
			"completedAt":"2026-12-03T22:00:00.000000002Z","tlsVerified":true,"httpStatus":204}
	}`
	item := statusevidence.ReadItem{Kind: statusevidence.KindRoute, ComponentID: "web", RouteID: "public~site", RouteVersion: "1.0", SnapshotID: "snapshot-1"}
	out := statusevidence.ReadEvidence{SnapshotID: "snapshot-1", MeasuredAt: time.Date(2026, 12, 3, 22, 0, 1, 0, time.UTC)}
	if err := decodeData(json.RawMessage(raw), item, &out); err != nil {
		t.Fatal(err)
	}
	route := out.Route
	if route == nil || route.InstalledFence == nil || route.InstalledFence.Revision != 4 || len(route.Destinations) != 1 ||
		route.Destinations[0].Instance == nil || !route.Destinations[0].Instance.RuntimeImageVerified ||
		route.Probe == nil || route.Probe.Backend != route.Destinations[0].Backend || route.Probe.HTTPStatus != 204 {
		t.Fatalf("route = %+v", route)
	}
	assertInvalidPayloadEdits(t, raw, item, out, []payloadEdit{
		{"missing fence", `,"installedFence":{"generation":"3","revision":"4"}`, ``},
		{"missing fence revision", `"generation":"3","revision":"4"}`, `"generation":"3"}`},
		{"missing in-flight count", `,"inFlight":0`, ``},
		{"non-serving destination", `"accepting":true`, `"accepting":false`},
		{"instance without backend", `"backend":` + payloadTestBackend + `,`, ``},
		{"claim-point mismatch", `"destinationSnapshotId":"snapshot-1"`, `"destinationSnapshotId":"snapshot-2"`},
		{"version mismatch", `"edgeConfigVersion":"edge-2","installedFence"`, `"edgeConfigVersion":"edge-3","installedFence"`},
		{"non-canonical timestamp", `22:00:00.000000001Z`, `22:00:00.1Z`},
		{"missing TLS result", `,"tlsVerified":true`, ``},
	})
}

func TestDecodeRetiredRoutePayload(t *testing.T) {
	raw := `{"ref":{"id":"former","version":"2"},"removedAtRevision":"4","edgeConfigVersion":"edge-2","destinations":[]}`
	item := statusevidence.ReadItem{Kind: statusevidence.KindRetiredRoute, RouteID: "former", RouteVersion: "2", RemovedAtRevision: 4}
	var out statusevidence.ReadEvidence
	if err := decodeData(json.RawMessage(raw), item, &out); err != nil {
		t.Fatal(err)
	}
	if out.Route == nil || out.Route.InstalledFence != nil || out.Route.Destinations == nil || len(out.Route.Destinations) != 0 {
		t.Fatalf("retired route = %+v", out.Route)
	}
	destinations := make([]string, 101)
	for i := range destinations {
		destinations[i] = fmt.Sprintf(`{"destinationId":"edge-%d","accepting":false,"inFlight":1}`, i)
	}
	hundred := strings.Replace(raw, "[]", "["+strings.Join(destinations[:100], ",")+"]", 1)
	if err := decodeData(json.RawMessage(hundred), item, &out); err != nil || len(out.Route.Destinations) != 100 {
		t.Fatalf("full 100-destination snapshot was not accepted: %v", err)
	}
	assertInvalidPayloadEdits(t, raw, item, out, []payloadEdit{
		{"missing complete snapshot", `,"destinations":[]`, ``},
		{"wrong retirement episode", `"removedAtRevision":"4"`, `"removedAtRevision":"5"`},
		{"too many destinations", "[]", "[" + strings.Join(destinations, ",") + "]"},
	})
}

func TestDecodeJobPayload(t *testing.T) {
	raw := `{
		"runKey":"run~original","runDefinitionDigest":"` + payloadTestPlan + `","executionEvidenceRef":"record-7",
		"sourceGeneration":"1","sourceRevision":"2","state":"succeeded","imageDigest":"` + payloadTestImage + `",
		"clusterId":"original","namespaceUid":"ns-1","jobName":"job-1","jobUid":"job-uid-1","runtimeImageDigest":"` + payloadTestRuntime + `",
		"completedAt":"2026-12-03T21:50:00.000000000Z","bindings":[{"kind":"database","id":"db-1","version":"v~1","slot":"DATABASE_URL"}]
	}`
	item := statusevidence.ReadItem{Kind: statusevidence.KindJob, ComponentID: "migration", RunKey: "run~original",
		RunDefinitionDigest: payloadTestPlan, ExecutionEvidenceRef: "record-7"}
	out := statusevidence.ReadEvidence{MeasuredAt: time.Date(2026, 12, 3, 22, 0, 1, 0, time.UTC)}
	if err := decodeData(json.RawMessage(raw), item, &out); err != nil {
		t.Fatal(err)
	}
	job := out.Job
	if job == nil || job.ComponentID != "migration" || job.SourceGeneration != 1 || job.SourceRevision != 2 ||
		job.JobUID != "job-uid-1" || !job.RuntimeImageVerified || job.RuntimeImageDigest != payloadTestRuntime ||
		len(job.Bindings) != 1 || job.Bindings[0].Version != "v~1" {
		t.Fatalf("job = %+v", job)
	}
	assertInvalidPayloadEdits(t, raw, item, out, []payloadEdit{
		{"missing succeeded bindings", `,"bindings":[{"kind":"database","id":"db-1","version":"v~1","slot":"DATABASE_URL"}]`, ``},
		{"bad evidence reference", `"record-7"`, `"record-8"`},
		{"bad source revision", `"sourceRevision":"2"`, `"sourceRevision":"0"`},
		{"partial reservation", `"namespaceUid":"ns-1",`, ``},
		{"missing terminal UID", `"jobUid":"job-uid-1",`, ``},
		{"completion after measurement", `21:50:00.000000000Z`, `22:10:00.000000000Z`},
		{"unknown state", `"state":"succeeded"`, `"state":"completed"`},
	})
}

type payloadEdit struct {
	name, original, replacement string
}

func assertInvalidPayloadEdits(t *testing.T, raw string, item statusevidence.ReadItem, baseline statusevidence.ReadEvidence, edits []payloadEdit) {
	t.Helper()
	for _, edit := range edits {
		t.Run(edit.name, func(t *testing.T) {
			mutated := strings.Replace(raw, edit.original, edit.replacement, 1)
			if mutated == raw {
				t.Fatal("edit did not change payload")
			}
			out := baseline
			if err := decodeData(json.RawMessage(mutated), item, &out); err == nil {
				t.Fatal("accepted malformed payload")
			}
		})
	}
}
