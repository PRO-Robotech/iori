// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeupdate

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestVerifyPreparedDeploymentUpdates(t *testing.T) {
	for _, transition := range []string{"close", "open", "apply"} {
		t.Run(transition, func(t *testing.T) {
			fixture := updateTestFixture(t, transition)
			if err := fixture.verify(t); err != nil || fixture.authorizations != 1 {
				t.Fatalf("exact prepared UPDATE rejected: %v, authorizations %d", err, fixture.authorizations)
			}
		})
	}
}

func TestVerifyRejectsUnboundDeploymentUpdates(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*updateFixture)
	}{
		{"delete", func(f *updateFixture) { f.req.Operation = "DELETE" }},
		{"scale", func(f *updateFixture) { f.req.Subresource = "scale" }},
		{"status", func(f *updateFixture) { f.req.RequestSubresource = "status" }},
		{"effective conversion", func(f *updateFixture) { f.req.RequestKind = &GroupVersionKind{"apps", "v1beta1", "Deployment"} }},
		{"wrong resource", func(f *updateFixture) { f.req.Resource.Resource = "replicasets" }},
		{"different writer", func(f *updateFixture) { f.req.User.Username += "-other" }},
		{"different pod", func(f *updateFixture) {
			f.req.User.Extra["authentication.kubernetes.io/pod-name"] = []string{"another-pod"}
		}},
		{"different token", func(f *updateFixture) { delete(f.req.User.Extra, "authentication.kubernetes.io/credential-id") }},
		{"replica change", func(f *updateFixture) { field(f.next, "spec")["replicas"] = 30 }},
		{"selector change", func(f *updateFixture) { field(f.next, "spec", "selector", "matchLabels")["app"] = "other" }},
		{"status change", func(f *updateFixture) { field(f.next, "status")["replicas"] = 1 }},
		{"lost status", func(f *updateFixture) { delete(f.next, "status") }},
		{"generation changed twice", func(f *updateFixture) { field(f.next, "metadata")["generation"] = 7 }},
		{"new resource version", func(f *updateFixture) { field(f.next, "metadata")["resourceVersion"] = "after-storage" }},
		{"deletion during update", func(f *updateFixture) { field(f.next, "metadata")["deletionTimestamp"] = "2026-12-16T00:00:00Z" }},
		{"different object UID", func(f *updateFixture) { field(f.next, "metadata")["uid"] = testPodUID }},
		{"different birth marker", func(f *updateFixture) {
			field(f.next, "metadata", "annotations")[kubeobserve.WorkloadSlotIntentAnnotation] = "sha256:" + strings.Repeat("d", 64)
		}},
		{"different Namespace lifetime", func(f *updateFixture) {
			field(f.next, "metadata", "annotations")[kubeobserve.WorkloadSlotNamespaceUIDAnnotation] = testPodUID
		}},
		{"different ServiceAccount lifetime", func(f *updateFixture) {
			field(f.next, "metadata", "annotations")[kubeobserve.WorkloadSlotServiceAccountUIDAnnotation] = testPodUID
		}},
		{"added template field", func(f *updateFixture) { field(f.next, "spec", "template", "spec")["hostNetwork"] = true }},
		{"removed native template default", func(f *updateFixture) { delete(field(f.next, "spec", "template", "spec"), "schedulerName") }},
		{"different probe value", func(f *updateFixture) {
			pod := field(f.next, "spec", "template", "spec")
			field(pod["containers"].([]any)[0].(object), "readinessProbe")["successThreshold"] = 2
		}},
		{"field ownership outside reservation", func(f *updateFixture) { f.effectFields()["f:status"] = object{} }},
		{"new field manager", func(f *updateFixture) {
			metadata := field(f.next, "metadata")
			metadata["managedFields"] = append(metadata["managedFields"].([]any), managedEntry("unrelated", "", object{"f:spec": object{"f:template": object{}}}))
		}},
		{"status manager change", func(f *updateFixture) {
			fields := field(f.next, "metadata")["managedFields"].([]any)
			fields[1].(object)["fieldsV1"] = object{"f:spec": object{"f:replicas": object{}}}
		}},
		{"authority unavailable", func(f *updateFixture) { f.authorizeErr = workloadfence.ErrUnavailable }},
		{"authority supplies no preparation", func(f *updateFixture) { f.skipMatch = true }},
		{"stale prepared resource version", func(f *updateFixture) { f.patch.Before.ResourceVersion = "previous" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := updateTestFixture(t, "apply")
			tc.edit(fixture)
			if err := fixture.verify(t); err == nil {
				t.Fatal("allowed a mismatched UPDATE")
			}
		})
	}
}

const (
	testPodUID     = "a1112233-4455-4677-8899-aabbccddeeff"
	testObjectUID  = "b1112233-4455-4677-8899-aabbccddeeff"
	testAccountUID = "c1112233-4455-4677-8899-aabbccddeeff"
	testAppUID     = "d1112233-4455-4677-8899-aabbccddeeff"
	testWriterUID  = "e1112233-4455-4677-8899-aabbccddeeff"
)

type updateFixture struct {
	slot           Slot
	req            Request
	patch          workloadfence.Patch
	old, next      object
	authorizeErr   error
	skipMatch      bool
	authorizations int
}

func (f *updateFixture) verify(t *testing.T) error {
	t.Helper()
	f.req.OldObject, f.req.Object = marshal(t, f.old), marshal(t, f.next)
	return Verify(t.Context(), f.req, f.slot, func(_ context.Context, before workloadfence.ObjectState, match func(workloadfence.Patch) error) error {
		f.authorizations++
		if f.authorizeErr != nil || f.skipMatch {
			return f.authorizeErr
		}
		if before.Object != f.slot.Object {
			return errors.New("mismatched object lifetime")
		}
		return match(f.patch)
	})
}

func (f *updateFixture) effectFields() object {
	rows := field(f.next, "metadata")["managedFields"].([]any)
	return field(rows[len(rows)-1].(object), "fieldsV1")
}

func updateTestFixture(t *testing.T, transition string) *updateFixture {
	t.Helper()
	env, app := "ien-11111111111111111", "iap-11111111111111111"
	const writer, credential = "system:serviceaccount:iori-system:iori-controller", "JTI=f1112233-4455-4677-8899-aabbccddeeff"
	slot := Slot{
		Object:        workloadfence.Object{ClusterID: "cluster", Namespace: "account", Name: env, UID: testObjectUID, NamespaceUID: testAccountUID},
		ApplicationID: app, ServiceAccountUID: testAppUID,
		CreationMarker: "sha256:" + strings.Repeat("b", 64), FieldManager: "Go-http-client",
		Writer: kubeobserve.PreparedWorkloadCreateActor{Username: writer, UID: testWriterUID, Namespace: "iori-system", ServiceAccount: "iori-controller",
			PodName: "controller-59f", PodUID: testPodUID, CredentialID: credential},
	}
	req := Request{
		UID: "12112233-4455-4677-8899-aabbccddeeff", Name: env, Namespace: slot.Object.Namespace, Operation: "UPDATE",
		Kind: GroupVersionKind{"apps", "v1", "Deployment"}, Resource: GroupVersionResource{"apps", "v1", "deployments"},
		User: User{Username: writer, UID: testWriterUID, Groups: []string{"system:serviceaccounts", "system:serviceaccounts:iori-system", "system:authenticated"},
			Extra: map[string][]string{"authentication.kubernetes.io/pod-name": {slot.Writer.PodName},
				"authentication.kubernetes.io/pod-uid": {testPodUID}, "authentication.kubernetes.io/credential-id": {credential}}},
	}
	before := workloadfence.ObjectState{Object: slot.Object, ResourceVersion: "exact-storage-version", Command: "none"}
	patch := workloadfence.Patch{Command: before.Command}
	switch transition {
	case "close":
		before.Gate, patch.Gate = "bootstrap", "closed-"+strings.Repeat("c", 64)
	case "open":
		before.Gate, patch.Gate = "closed-"+strings.Repeat("c", 64), "open-"+strings.Repeat("d", 64)
	case "apply":
		before.Gate = "open-" + strings.Repeat("d", 64)
		patch.Gate, patch.Command = before.Gate, "cmd-"+strings.Repeat("e", 64)
		patch.Workload = &workloadfence.WorkloadChange{Replicas: 2, Template: marshal(t, activeTemplate(app))}
	default:
		t.Fatalf("unknown update transition %q", transition)
	}
	patch.Before = before
	old := nativeOldDeployment(slot, before)
	next, err := nativecreate.DecodeObject(marshal(t, old))
	if err != nil {
		t.Fatal(err)
	}
	applyFixtureEffect(t, next, slot, patch)
	return &updateFixture{slot: slot, req: req, patch: patch, old: old, next: next}
}

func nativeOldDeployment(slot Slot, before workloadfence.ObjectState) object {
	creation := kubeobserve.WorkloadSlotIntentAnnotation
	gate, command := kubeobserve.WorkloadGateAnnotation, kubeobserve.WorkloadCommandAnnotation
	return object{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": object{
			"name": slot.Object.Name, "namespace": slot.Object.Namespace, "uid": slot.Object.UID,
			"creationTimestamp": "2026-12-15T21:00:00Z", "generation": 5, "resourceVersion": before.ResourceVersion,
			"annotations": object{
				gate: before.Gate, command: before.Command, creation: slot.CreationMarker,
				kubeobserve.WorkloadSlotNamespaceUIDAnnotation:      slot.Object.NamespaceUID,
				kubeobserve.WorkloadSlotServiceAccountUIDAnnotation: slot.ServiceAccountUID,
			},
			"managedFields": []any{
				managedEntry("iori-native-create", "", object{
					"f:metadata": object{"f:annotations": object{".": object{}, "f:" + gate: object{}, "f:" + command: object{}, "f:" + creation: object{}}},
					"f:spec":     object{"f:replicas": object{}, "f:selector": object{}, "f:template": object{}},
				}),
				managedEntry("kube-controller-manager", "status", object{"f:status": object{"f:observedGeneration": object{}}}),
			},
		},
		"spec": object{
			"replicas": 0, "selector": object{"matchLabels": object{"app": slot.Object.Name}},
			"template": object{"metadata": object{"labels": object{"app": slot.Object.Name}}, "spec": object{
				"serviceAccountName": slot.ApplicationID, "serviceAccount": slot.ApplicationID, "automountServiceAccountToken": false,
				"containers": []any{object{"name": "dormant", "image": "registry.example/dormant"}},
			}},
		},
		"status": object{"observedGeneration": 4},
	}
}

func applyFixtureEffect(t *testing.T, doc object, slot Slot, patch workloadfence.Patch) {
	t.Helper()
	metadata := field(doc, "metadata")
	gate, command := kubeobserve.WorkloadGateAnnotation, kubeobserve.WorkloadCommandAnnotation
	annotations := field(metadata, "annotations")
	metadata["generation"] = 6
	annotations[gate], annotations[command] = patch.Gate, patch.Command
	rows := metadata["managedFields"].([]any)
	creator := field(rows[0].(object), "fieldsV1")
	marker := gate
	changed := object{}
	if patch.Workload != nil {
		marker = command
		spec := field(doc, "spec")
		spec["replicas"] = patch.Workload.Replicas
		spec["template"] = nativeActiveTemplate(slot.ApplicationID)
		delete(field(creator, "f:spec"), "f:replicas")
		delete(field(creator, "f:spec"), "f:template")
		changed["f:spec"] = object{"f:replicas": object{}, "f:template": object{"f:spec": object{"f:containers": object{}}}}
	}
	delete(field(creator, "f:metadata", "f:annotations"), "f:"+marker)
	changed["f:metadata"] = object{"f:annotations": object{"f:" + marker: object{}}}
	metadata["managedFields"] = append(rows, managedEntry(slot.FieldManager, "", changed))
}

func activeTemplate(app string) object {
	return object{
		"metadata": object{"labels": object{"app": "ien-11111111111111111"}},
		"spec": object{
			"serviceAccountName": app, "automountServiceAccountToken": false, "enableServiceLinks": false,
			"securityContext": object{"runAsNonRoot": true},
			"containers": []any{object{
				"name": "app", "image": "registry.example/app@sha256:" + strings.Repeat("a", 64),
				"readinessProbe": object{"httpGet": object{"path": "/ready", "port": 8080, "scheme": "HTTP"},
					"periodSeconds": 5, "failureThreshold": 2, "timeoutSeconds": 2},
			}},
			"initContainers": []any{object{"name": "iori-launch-init", "image": "registry.example/launcher@sha256:" + strings.Repeat("b", 64)}},
			"volumes": []any{object{
				"name": "vault-auth", "projected": object{"sources": []any{object{
					"serviceAccountToken": object{"path": "token", "audience": "vault", "expirationSeconds": 600},
				}}},
			}},
		},
	}
}

func nativeActiveTemplate(app string) object {
	template := activeTemplate(app)
	pod := field(template, "spec")
	pod["serviceAccount"], pod["dnsPolicy"], pod["schedulerName"] = app, "ClusterFirst", "default-scheduler"
	pod["restartPolicy"], pod["terminationGracePeriodSeconds"] = "Always", 30
	for _, key := range []string{"containers", "initContainers"} {
		container := pod[key].([]any)[0].(object)
		container["imagePullPolicy"], container["resources"] = "IfNotPresent", object{}
		container["terminationMessagePath"], container["terminationMessagePolicy"] = "/dev/termination-log", "File"
	}
	appContainer := pod["containers"].([]any)[0].(object)
	field(appContainer, "readinessProbe")["successThreshold"] = 1
	field(pod["volumes"].([]any)[0].(object), "projected")["defaultMode"] = 420
	return template
}

func field(doc object, path ...string) object {
	for _, key := range path {
		doc = doc[key].(object)
	}
	return doc
}

func marshal(t *testing.T, data any) []byte {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func managedEntry(manager, subresource string, fields object) object {
	entry := object{
		"manager": manager, "operation": "Update", "apiVersion": "apps/v1", "time": "2026-12-15T21:00:01Z",
		"fieldsType": "FieldsV1", "fieldsV1": fields,
	}
	if subresource != "" {
		entry["subresource"] = subresource
	}
	return entry
}
