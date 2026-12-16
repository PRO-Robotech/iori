// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativecreate

import "reflect"

// Kubernetes populates managedFields before REST PrepareForCreate. CREATE
// can also supply managedFields, so stripping arbitrary entries would let a
// different manager or field ownership pass the full-object comparison.
// https://github.com/kubernetes/kubernetes/blob/v1.34.13/staging/src/k8s.io/apiserver/pkg/endpoints/handlers/create.go#L178-L191
// https://github.com/kubernetes/kubernetes/blob/v1.34.13/staging/src/k8s.io/apimachinery/pkg/util/managedfields/internal/fieldmanager.go#L105-L126
func nativeManagedFields(document, metadata object) bool {
	entries, ok := metadata["managedFields"].([]any)
	if !ok || len(entries) != 1 {
		return false
	}
	entry, ok := entries[0].(object)
	return ok && len(entry) == 6 && entry["apiVersion"] == document["apiVersion"] &&
		entry["fieldsType"] == "FieldsV1" && entry["manager"] == FieldManager && entry["operation"] == "Update" &&
		nativeTimestamp(entry["time"]) && reflect.DeepEqual(entry["fieldsV1"], nativeFieldSet(document, metadata))
}

func nativeFieldSet(document, metadata object) object {
	if document["kind"] == "ConfigMap" {
		// The material writer supplies no labels or annotations. Kubernetes
		// tracks the immutable switch and the keys of its non-atomic data map.
		data, _ := document["data"].(object)
		owned := object{".": object{}}
		for name := range data {
			owned["f:"+name] = object{}
		}
		return object{"f:immutable": object{}, "f:data": owned}
	}
	fields := object{"f:metadata": metadataFields(metadata)}
	switch document["kind"] {
	case "ServiceAccount":
		fields["f:automountServiceAccountToken"] = object{}
	case "Deployment":
		fields["f:spec"] = deploymentFieldSet(document)
	}
	return fields
}

func metadataFields(metadata object) object {
	fields := make(object, 2)
	for _, field := range []string{"annotations", "labels"} {
		values, _ := metadata[field].(object)
		if len(values) > 0 {
			owned := object{".": object{}}
			for key := range values {
				owned["f:"+key] = object{}
			}
			fields["f:"+field] = owned
		}
	}
	return fields
}

func deploymentFieldSet(document object) object {
	spec, _ := document["spec"].(object)
	template, _ := spec["template"].(object)
	metadata, _ := template["metadata"].(object)
	pod, _ := template["spec"].(object)
	containers, _ := pod["containers"].([]any)
	if len(containers) != 1 {
		return nil
	}
	container, _ := containers[0].(object)
	containerFields := presentFields(container, "name", "image", "command", "imagePullPolicy", "resources",
		"terminationMessagePath", "terminationMessagePolicy")
	containerFields["."] = object{}
	podFields := presentFields(pod, "automountServiceAccountToken", "enableServiceLinks", "serviceAccountName", "serviceAccount",
		"dnsPolicy", "restartPolicy", "schedulerName", "securityContext", "terminationGracePeriodSeconds")
	podFields["f:containers"] = object{`k:{"name":"dormant"}`: containerFields}
	return object{
		"f:replicas": object{}, "f:selector": object{},
		"f:progressDeadlineSeconds": object{}, "f:revisionHistoryLimit": object{},
		"f:strategy": object{
			"f:type": object{}, "f:rollingUpdate": object{".": object{}, "f:maxSurge": object{}, "f:maxUnavailable": object{}},
		},
		"f:template": object{"f:metadata": metadataFields(metadata), "f:spec": podFields},
	}
}

func presentFields(values object, names ...string) object {
	fields := make(object, len(names))
	for _, name := range names {
		if _, present := values[name]; present {
			fields["f:"+name] = object{}
		}
	}
	return fields
}
