// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationjob

import (
	"bytes"
	"encoding/json"
	"maps"

	"github.com/PRO-Robotech/iori/internal/applicationpublish"
)

type fields = map[string]any

type nativeObject struct {
	APIVersion  string            `json:"apiVersion"`
	Kind        string            `json:"kind"`
	Metadata    metadata          `json:"metadata"`
	Spec        fields            `json:"spec,omitempty"`
	Status      json.RawMessage   `json:"status,omitempty"`
	Automount   *bool             `json:"automountServiceAccountToken,omitempty"`
	Secrets     []json.RawMessage `json:"secrets,omitempty"`
	PullSecrets []json.RawMessage `json:"imagePullSecrets,omitempty"`
}

type metadata struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace"`
	UID             string            `json:"uid,omitempty"`
	ResourceVersion string            `json:"resourceVersion,omitempty"`
	Generation      int64             `json:"generation,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
	GenerateName    string            `json:"generateName,omitempty"`
	DeletionTime    *string           `json:"deletionTimestamp,omitempty"`
	DeletionGrace   *int64            `json:"deletionGracePeriodSeconds,omitempty"`
	OwnerReferences []json.RawMessage `json:"ownerReferences,omitempty"`
	Finalizers      []string          `json:"finalizers,omitempty"`
}

func serviceAccount(name, orderName string) nativeObject {
	disabled := false
	return nativeObject{APIVersion: "v1", Kind: "ServiceAccount", Automount: &disabled,
		Metadata: metadata{Name: name, Namespace: namespace, Labels: map[string]string{ownerLabel: ownerName},
			Annotations: map[string]string{accountOrderKey: orderName}}}
}

func (cfg Config) job(order applicationpublish.Order, name, accountUID string) nativeObject {
	const work = "/work"
	item := func(key, path string) fields { return fields{"key": key, "path": path} }
	configVolume := func(name, config string, items ...fields) fields {
		return fields{"name": name, "configMap": fields{"name": config, "defaultMode": 0444, "items": items}}
	}
	trustSource := func(name, path string) fields {
		return fields{"configMap": fields{"name": name, "items": []fields{item("ca.crt", path)}}}
	}
	mount := func(name, path string) fields {
		return fields{"name": name, "mountPath": path, "readOnly": true}
	}
	container := func(name, image string, args []string) fields {
		return fields{
			"name": name, "image": image, "args": args, "resources": fields{},
			"imagePullPolicy": "IfNotPresent", "terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File",
			"securityContext": fields{
				"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": fields{"drop": []string{"ALL"}},
			},
		}
	}

	stage := container("stage-adapter", cfg.AdapterImage, []string{"install-application-publisher"})
	stage["volumeMounts"] = []fields{{"name": "work", "mountPath": work}}
	publisher := container("publisher", cfg.ToolingImage,
		[]string{"publish-application", order.AccountID, order.ApplicationID, order.Source, cfg.Registry, accountUID})
	publisher["command"] = []string{work + "/iori-adapter"}
	publisher["resources"] = fields{
		"requests": fields{"cpu": "50m", "memory": "128Mi"}, "limits": fields{"cpu": "500m", "memory": "384Mi"},
	}
	publisher["volumeMounts"] = []fields{
		mount("source-ca", "/inputs/source"), mount("zot-ca", "/inputs/zot"), mount("signer", "/inputs/signer"),
		mount("signer-trust", "/inputs/signer-trust"), mount("zot-identity", "/inputs/zot-identity"),
		{"name": "work", "mountPath": work},
	}
	pod := fields{
		"serviceAccountName":           order.AccountID + "--" + order.ApplicationID,
		"automountServiceAccountToken": false, "enableServiceLinks": false,
		"restartPolicy": "Never", "dnsPolicy": "ClusterFirst", "schedulerName": "default-scheduler", "terminationGracePeriodSeconds": 30,
		"nodeSelector": fields{"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
		"securityContext": fields{
			"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
			"seccompProfile": fields{"type": "RuntimeDefault"},
		},
		"volumes": []fields{
			configVolume("source-ca", "application-publisher-config", item("source-ca.crt", "ca.crt")),
			configVolume("zot-ca", "trust-zot-server", item("ca.crt", "ca.crt")),
			{"name": "signer", "secret": fields{"secretName": "tls-application-publisher", "defaultMode": 0440,
				"items": []fields{item("tls.key", "tls.key"), item("tls.crt", "tls.crt")}}},
			{"name": "signer-trust", "projected": fields{"defaultMode": 0444, "sources": []fields{
				trustSource("trust-openbao-root", "root.crt"),
				trustSource("trust-image-signing", "ca.crt"),
			}}},
			{"name": "zot-identity", "projected": fields{"defaultMode": 0440, "sources": []fields{
				{"serviceAccountToken": fields{"path": "token", "audience": "https://" + applicationpublish.Destination + "/publisher",
					"expirationSeconds": 600}},
			}}},
			{"name": "work", "emptyDir": fields{"medium": "Memory", "sizeLimit": "256Mi"}},
		},
		"initContainers": []fields{stage},
		"containers":     []fields{publisher},
	}
	return nativeObject{
		APIVersion: "batch/v1", Kind: "Job",
		Metadata: metadata{Name: name, Namespace: namespace, Labels: map[string]string{ownerLabel: ownerName},
			Annotations: map[string]string{accountUIDKey: accountUID}},
		Spec: fields{
			"activeDeadlineSeconds": 540, "backoffLimit": 0, "parallelism": 1, "completions": 1, "suspend": false,
			"completionMode": "NonIndexed", "podReplacementPolicy": "Failed", "manualSelector": false,
			"template": fields{"metadata": fields{"labels": fields{"app.kubernetes.io/name": workerName}}, "spec": pod},
		},
	}
}

func (got nativeObject) hasIdentity(want nativeObject) bool {
	m := got.Metadata
	return got.APIVersion == want.APIVersion && got.Kind == want.Kind &&
		m.Name == want.Metadata.Name && m.Namespace == namespace && uidPattern.MatchString(m.UID) &&
		m.ResourceVersion != "" && m.GenerateName == "" && m.DeletionTime == nil && m.DeletionGrace == nil &&
		len(m.OwnerReferences) == 0 && len(m.Finalizers) == 0 && maps.Equal(m.Labels, want.Metadata.Labels) &&
		maps.Equal(m.Annotations, want.Metadata.Annotations)
}

func matchesAccount(got, want nativeObject) bool {
	return got.hasIdentity(want) && got.Automount != nil && !*got.Automount && len(got.Secrets) == 0 &&
		len(got.PullSecrets) == 0 && len(got.Spec) == 0 && len(got.Status) == 0
}

func matchesJob(got, want nativeObject) bool {
	if !got.hasIdentity(want) || got.Metadata.Generation != 1 || got.Automount != nil || len(got.Secrets) != 0 || len(got.PullSecrets) != 0 {
		return false
	}
	expected := nativeJobSpec(want, got.Metadata.UID)
	template, _ := got.Spec["template"].(fields)
	pod, _ := template["spec"].(fields)
	meta, _ := template["metadata"].(fields)
	// Kubernetes may include the legacy alias and a zero template timestamp.
	if value, valid := pod["serviceAccount"].(string); valid && value == pod["serviceAccountName"] {
		delete(pod, "serviceAccount")
	}
	if value, exists := meta["creationTimestamp"]; exists && value == nil {
		delete(meta, "creationTimestamp")
	}
	actual, err := json.Marshal(got.Spec)
	return err == nil && bytes.Equal(actual, expected)
}

func nativeJobSpec(want nativeObject, uid string) []byte {
	spec := maps.Clone(want.Spec)
	spec["selector"] = fields{"matchLabels": fields{"batch.kubernetes.io/controller-uid": uid}}
	template := maps.Clone(spec["template"].(fields))
	labels := maps.Clone(template["metadata"].(fields)["labels"].(fields))
	labels["batch.kubernetes.io/controller-uid"], labels["controller-uid"] = uid, uid
	name := want.Metadata.Name
	labels["batch.kubernetes.io/job-name"], labels["job-name"] = name, name
	template["metadata"] = fields{"labels": labels}
	spec["template"] = template
	raw, _ := json.Marshal(spec)
	return raw
}
