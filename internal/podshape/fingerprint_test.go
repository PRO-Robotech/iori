// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package podshape

import (
	"errors"
	"strings"
	"testing"
)

const finalPod = `{
  "apiVersion":"v1","kind":"Pod",
  "metadata":{"name":"worker","namespace":"account","uid":"ab0d28de-91a7-4ed6-8bf8-132ff9dc772b","generation":1,
    "labels":{"component":"web","revision":"7"},"annotations":{"vault.hashicorp.com/role":"old-role"},
    "ownerReferences":[{"kind":"Job","uid":"job-uid","controller":true}]},
  "spec":{"serviceAccountName":"app-a","activeDeadlineSeconds":9007199254740992,
    "containers":[{"name":"app","image":"registry.test/project:v1","args":["one","two"]}]}}
`

func TestPodShapeKeepsExecutionFieldsAcrossBinding(t *testing.T) {
	const persistedPod = `{
  "kind":"Pod","apiVersion":"v1",
  "status":{"phase":"Running"},
  "spec":{"nodeName":"worker-node","activeDeadlineSeconds":9007199254740992,"serviceAccountName":"app-a",
    "containers":[{"name":"app","image":"registry.test/project:v1","args":["one","two"]}]},
  "metadata":{"resourceVersion":"500","creationTimestamp":"2026-12-05T00:00:00Z","managedFields":[],
    "namespace":"account","name":"worker","uid":"ab0d28de-91a7-4ed6-8bf8-132ff9dc772b","generation":1,
    "ownerReferences":[{"controller":true,"uid":"job-uid","kind":"Job"}],
    "annotations":{"vault.hashicorp.com/role":"old-role"},"labels":{"revision":"7","component":"web"}}}
`
	approved, err := FinalCreate([]byte(finalPod))
	if err != nil || approved == "" {
		t.Fatalf("unbound CREATE fingerprint: %v", err)
	}
	actual, err := Persisted([]byte(persistedPod))
	if err != nil || actual != approved {
		t.Fatalf("persisted Pod fingerprint after binding = %q, want %q (%v)", actual, approved, err)
	}
	if _, err := FinalCreate([]byte(persistedPod)); !errors.Is(err, ErrInvalidPod) {
		t.Fatalf("bound Pod accepted as unbound CREATE: %v", err)
	}

	for _, test := range []struct{ name, from, to string }{
		{"different UID", "ab0d28de-91a7-4ed6-8bf8-132ff9dc772b", "86e03187-296a-444a-bd6e-134f3d79cd6f"},
		{"different owner", `"job-uid"`, `"other-owner"`},
		{"different Pod generation", `"generation":1`, `"generation":2`},
		{"Vault role", `"old-role"`, `"other-role"`},
		{"revision label", `"revision":"7"`, `"revision":"8"`},
		{"container image", "registry.test/project:v1", "registry.test/project:v2"},
		{"argument order", `"one","two"`, `"two","one"`},
		{"future field", `"serviceAccountName":"app-a"`, `"serviceAccountName":"app-a","runtimeClassName":"alt"`},
		{"ServiceAccount", `"app-a"`, `"other-app"`},
		{"neighboring int64", "9007199254740992", "9007199254740993"},
	} {
		t.Run(test.name, func(t *testing.T) {
			actual, err := Persisted([]byte(strings.Replace(persistedPod, test.from, test.to, 1)))
			if err != nil || actual == approved {
				t.Fatalf("changed Pod matched the CREATE shape: %v", err)
			}
		})
	}
}

func TestPodShapeRejectsInvalidJSONOrIdentity(t *testing.T) {
	for _, raw := range []string{
		finalPod + `{}`,
		strings.Replace(finalPod, `"revision":"7"`, `"revision":"7","revision":"8"`, 1),
		strings.Replace(finalPod, `"worker"`, `null`, 1),
		strings.Replace(finalPod, "ab0d28de-91a7-4ed6-8bf8-132ff9dc772b", "not-a-uid", 1),
		strings.Replace(finalPod, `"annotations":`, `"deletionTimestamp":"2026-12-05T00:00:00Z","annotations":`, 1),
		strings.Replace(finalPod, `"spec":{`, `"spec":{"nodeName":123,`, 1),
		strings.Replace(finalPod, `"one"`, "\"\xff\"", 1),
	} {
		if _, err := Persisted([]byte(raw)); !errors.Is(err, ErrInvalidPod) {
			t.Fatalf("invalid Pod yielded fingerprint: %v", err)
		}
	}
}

func TestTerminalJobShapeRestoresOnlyTheTrackingFinalizer(t *testing.T) {
	const tracker = `"` + JobTrackingFinalizer + `"`
	const other = `"guard.example/first","guard.example/second"`
	manyOthers := strings.Repeat(other+",", maxTerminalJobPositions/2-1) + other
	withFinalizers := func(items string) string {
		return strings.Replace(finalPod, `"metadata":{`, `"metadata":{"finalizers":[`+items+`],`, 1)
	}
	for _, test := range []struct {
		name, create, terminal string
		want                   bool
	}{
		{name: "removed sole tracker", create: withFinalizers(tracker), terminal: finalPod, want: true},
		{name: "removed appended tracker", create: withFinalizers(other + "," + tracker), terminal: withFinalizers(other), want: true},
		{name: "removed first tracker", create: withFinalizers(tracker + "," + other), terminal: withFinalizers(other), want: true},
		{name: "appended tracker after many other finalizers", create: withFinalizers(manyOthers + "," + tracker), terminal: withFinalizers(manyOthers), want: true},
		{name: "tracker outside bounded search", create: withFinalizers(tracker + "," + manyOthers), terminal: withFinalizers(manyOthers)},
		{name: "untracked CREATE", create: finalPod, terminal: finalPod},
		{name: "retained tracker", create: withFinalizers(tracker), terminal: withFinalizers(tracker)},
		{name: "duplicate CREATE tracker", create: withFinalizers(tracker + "," + tracker), terminal: finalPod},
		{name: "added other finalizers", create: withFinalizers(tracker), terminal: withFinalizers(other)},
		{name: "removed other finalizers", create: withFinalizers(tracker + "," + other), terminal: finalPod},
		{name: "reordered other finalizers", create: withFinalizers(tracker + "," + other), terminal: withFinalizers(`"guard.example/second","guard.example/first"`)},
		{name: "changed annotation", create: withFinalizers(tracker), terminal: strings.Replace(finalPod, "old-role", "changed-role", 1)},
		{name: "changed image", create: withFinalizers(tracker), terminal: strings.Replace(finalPod, "project:v1", "project:v2", 1)},
		{name: "changed UID", create: withFinalizers(tracker), terminal: strings.Replace(finalPod, "ab0d28de-91a7-4ed6-8bf8-132ff9dc772b", "86e03187-296a-444a-bd6e-134f3d79cd6f", 1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			approved, err := FinalCreate([]byte(test.create))
			if err != nil {
				t.Fatal(err)
			}
			matched, err := MatchTerminalJobCreate([]byte(test.terminal), approved)
			if err != nil || matched != test.want {
				t.Fatalf("match = %t, want %t, error = %v", matched, test.want, err)
			}
			if test.want {
				strict, err := Persisted([]byte(test.terminal))
				if err != nil || strict == approved {
					t.Fatalf("strict persisted fingerprint accepted terminal change: %v", err)
				}
			}
		})
	}
}
