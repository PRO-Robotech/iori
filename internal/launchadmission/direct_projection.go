// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const directInputFileMode = 0o440

type directVolume struct {
	name, source string
	fields       map[string]any
}

func directInputVolume(a DirectApproval) directVolume {
	federated := a.FederationTokenAudience != ""
	files := []string{workloaddelivery.ConfigFileName}
	if federated {
		files = append(files, workloaddelivery.OwnerCAFileName)
	} else {
		files = append(files, workloaddelivery.KanameCAFileName, workloaddelivery.VaultCAFileName, workloaddelivery.SigningKeyFileName)
	}
	items := make([]any, 0, len(files))
	for _, file := range files {
		items = append(items, map[string]any{"key": file, "path": file})
	}
	podFields := []any{podFieldProjection(workloaddelivery.PodUIDFileName, "metadata.uid")}
	if federated {
		podFields = append(podFields, podFieldProjection(workloaddelivery.PodNameFileName, "metadata.name"))
	}
	sources := []any{
		map[string]any{"configMap": map[string]any{"name": a.ConfigMap, "items": items}},
		map[string]any{"downwardAPI": map[string]any{"items": podFields}},
		serviceAccountTokenProjection(workloaddelivery.TokenFileName, a.SubjectTokenAudience),
	}
	if federated {
		sources = append(sources, serviceAccountTokenProjection(workloaddelivery.FederationTokenFileName, a.FederationTokenAudience))
	}
	return directVolume{name: workloaddelivery.InputVolume, source: "projected", fields: map[string]any{
		"defaultMode": json.Number(strconv.Itoa(directInputFileMode)),
		"sources":     sources,
	}}
}

func podFieldProjection(path, field string) map[string]any {
	return map[string]any{"path": path, "fieldRef": map[string]any{"apiVersion": "v1", "fieldPath": field}}
}

func serviceAccountTokenProjection(path, audience string) map[string]any {
	return map[string]any{"serviceAccountToken": map[string]any{
		"path": path, "audience": audience, "expirationSeconds": json.Number("600"),
	}}
}

func directOutputVolume() directVolume {
	// Fit the complete supported set of escaped values in a bounded tmpfs.
	return directVolume{name: workloaddelivery.OutputVolume, source: "emptyDir", fields: map[string]any{
		"medium": "Memory", "sizeLimit": "64Mi",
	}}
}

func (v directVolume) kubeObject() map[string]any {
	return map[string]any{"name": v.name, v.source: v.fields}
}

func (v directVolume) matches(actual volume) bool {
	var name string
	if len(actual) != 2 || json.Unmarshal(actual["name"], &name) != nil || name != v.name {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(actual[v.source]))
	d.UseNumber()
	var fields map[string]any
	return d.Decode(&fields) == nil && reflect.DeepEqual(fields, v.fields)
}

// MatchesFederatedVolumes lets the runtime guard check the complete admitted
// volume set against the sealed template, including both token audiences.
func MatchesFederatedVolumes(volumes []map[string]json.RawMessage, configMap, subject, federation string) bool {
	if !workloaddelivery.ValidConfigMapName(configMap) || !workloaddelivery.ValidSubjectTokenAudience(subject) ||
		!workloaddelivery.ValidSubjectTokenAudience(federation) || subject == federation {
		return false
	}
	approval := DirectApproval{ConfigMap: configMap, SubjectTokenAudience: subject, FederationTokenAudience: federation}
	return directVolumes(volumes, directInputVolume(approval), directOutputVolume())
}

func directVolumes(volumes []volume, injected ...directVolume) bool {
	launcher := directVolume{name: launcherVolume, source: "emptyDir", fields: map[string]any{}}
	if len(volumes) != 1+len(injected) || !slices.ContainsFunc(volumes, launcher.matches) {
		return false
	}
	for _, v := range injected {
		if !slices.ContainsFunc(volumes, v.matches) {
			return false
		}
	}
	return true
}

type directMount struct {
	name, path string
	readOnly   bool
}

func directMounts(c container, want ...directMount) bool {
	if len(want) != len(c.Mounts) || len(c.Devices) != 0 {
		return false
	}
	for _, mount := range want {
		if !slices.ContainsFunc(c.Mounts, func(m volumeMount) bool {
			return m.Name == mount.name && m.exact(mount.path, mount.readOnly)
		}) {
			return false
		}
	}
	return true
}

func (m directMount) kubeObject() map[string]any {
	return map[string]any{"name": m.name, "mountPath": m.path, "readOnly": m.readOnly}
}

func directPatch(args []string, input, output directVolume) []patchOperation {
	inputMount := directMount{workloaddelivery.InputVolume, workloaddelivery.InputMount, true}
	outputMount := directMount{workloaddelivery.OutputVolume, workloaddelivery.OutputMount, false}
	appMount := directMount{workloaddelivery.OutputVolume, workloaddelivery.OutputMount, true}
	return []patchOperation{
		{Op: "add", Path: "/spec/initContainers/0/command", Value: []string{"/iori-launch"}},
		{Op: "add", Path: "/spec/initContainers/0/args", Value: args},
		{Op: "add", Path: "/spec/initContainers/0/volumeMounts/-", Value: inputMount.kubeObject()},
		{Op: "add", Path: "/spec/initContainers/0/volumeMounts/-", Value: outputMount.kubeObject()},
		{Op: "add", Path: "/spec/volumes/-", Value: input.kubeObject()},
		{Op: "add", Path: "/spec/volumes/-", Value: output.kubeObject()},
		{Op: "add", Path: "/spec/containers/0/volumeMounts/-", Value: appMount.kubeObject()},
	}
}
