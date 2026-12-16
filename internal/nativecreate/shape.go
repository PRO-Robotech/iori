// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package nativecreate fingerprints the prepared first CREATE of native Iori
// workload resources and compares it with the final validating admission shape.
package nativecreate

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	// FieldManager is the User-Agent of a prepared native CREATE. The API
	// server uses it as the field manager when the query does not set one.
	FieldManager = "iori-native-create"
	shapeDomain  = "iori/kubernetes/v1/first-create-shape\x00"
)

var ErrInvalidObject = errors.New("invalid first native CREATE object")

type object = map[string]any

// FinalObject carries the candidate lifetime and the exact normalized digest.
type FinalObject struct {
	APIVersion     string
	Kind           string
	Namespace      string
	Name           string
	UID            string
	Annotations    map[string]string
	ServiceAccount string
	ConfigMapData  map[string]string
	Digest         string
}

// Digest fingerprints the exact pre-API object saved before the writer POSTs.
func Digest(raw []byte) (string, error) {
	document, metadata, err := decodeNativeObject(raw)
	if err != nil {
		return "", err
	}
	for _, field := range []string{"uid", "creationTimestamp", "managedFields", "resourceVersion", "generation"} {
		if _, present := metadata[field]; present {
			return "", ErrInvalidObject
		}
	}
	applyNativeDefaults(document, metadata)
	return shapeDigest(document)
}

// Final verifies the server-populated CREATE metadata and fingerprints the
// entire candidate after removing the verified server-generated metadata.
func Final(raw []byte) (FinalObject, error) {
	document, metadata, err := decodeNativeObject(raw)
	if err != nil {
		return FinalObject{}, err
	}
	uid, _ := metadata["uid"].(string)
	if !jwsv1.ValidJTI(uid) || !nativeTimestamp(metadata["creationTimestamp"]) || !nativeManagedFields(document, metadata) {
		return FinalObject{}, ErrInvalidObject
	}
	delete(metadata, "uid")
	delete(metadata, "creationTimestamp")
	delete(metadata, "managedFields")
	annotations, _ := metadata["annotations"].(object)
	identity := FinalObject{
		APIVersion: stringField(document, "apiVersion"), Kind: stringField(document, "kind"),
		Namespace: stringField(metadata, "namespace"), Name: stringField(metadata, "name"), UID: uid,
		Annotations: make(map[string]string, len(annotations)),
	}
	for key, value := range annotations {
		text, ok := value.(string)
		if !ok {
			return FinalObject{}, ErrInvalidObject
		}
		identity.Annotations[key] = text
	}
	if identity.Kind == "Deployment" {
		identity.ServiceAccount = stringField(templateSpec(document), "serviceAccountName")
	}
	if identity.Kind == "ConfigMap" {
		data, _ := document["data"].(object)
		identity.ConfigMapData = make(map[string]string, len(data))
		for key, value := range data {
			identity.ConfigMapData[key] = value.(string)
		}
	}
	identity.Digest, err = shapeDigest(document)
	return identity, err
}

func decodeNativeObject(raw []byte) (document, metadata object, err error) {
	document, err = DecodeObject(raw)
	if err != nil {
		return nil, nil, ErrInvalidObject
	}
	metadata, _ = document["metadata"].(object)
	kind, version := stringField(document, "kind"), stringField(document, "apiVersion")
	if stringField(metadata, "name") == "" ||
		!(version == "apps/v1" && kind == "Deployment" || version == "v1" && (kind == "Namespace" || kind == "ServiceAccount" || kind == "ConfigMap")) {
		return nil, nil, ErrInvalidObject
	}
	if kind == "ConfigMap" && !validMaterialConfigMap(document, metadata) {
		return nil, nil, ErrInvalidObject
	}
	return document, metadata, nil
}

func validMaterialConfigMap(document, metadata object) bool {
	data, _ := document["data"].(object)
	if len(document) != 5 || document["immutable"] != true || len(data) != 2 || stringField(metadata, "namespace") == "" {
		return false
	}
	for key := range metadata {
		switch key {
		case "name", "namespace", "uid", "creationTimestamp", "managedFields":
		default:
			return false
		}
	}
	for _, value := range data {
		if text, ok := value.(string); !ok || text == "" {
			return false
		}
	}
	return true
}

func nativeTimestamp(value any) bool {
	text, _ := value.(string)
	timestamp, err := time.Parse(time.RFC3339, text)
	return err == nil && !timestamp.IsZero() && timestamp.UTC().Format(time.RFC3339) == text
}

func applyNativeDefaults(document, metadata object) {
	switch document["kind"] {
	case "Namespace":
		// Core/v1 Namespace defaults and its REST PrepareForCreate add
		// the name label, kubernetes finalizer and Active phase.
		// https://github.com/kubernetes/kubernetes/blob/v1.34.13/pkg/apis/core/v1/defaults.go#L315-L333
		// https://github.com/kubernetes/kubernetes/blob/v1.34.13/pkg/registry/core/namespace/strategy.go#L56-L79
		labels, _ := metadata["labels"].(object)
		if labels == nil {
			labels = make(object)
			metadata["labels"] = labels
		}
		addDefaults(labels, object{"kubernetes.io/metadata.name": metadata["name"]})
		addDefaults(document, object{
			"status": object{"phase": "Active"},
			"spec":   object{"finalizers": []any{"kubernetes"}},
		})
	case "Deployment":
		defaultDeployment(document, metadata)
	}
}

func shapeDigest(document object) (string, error) {
	canonical, err := json.Marshal(document)
	if err != nil {
		return "", ErrInvalidObject
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(append([]byte(shapeDomain), canonical...))), nil
}

func defaultDeployment(document, metadata object) {
	// https://github.com/kubernetes/kubernetes/blob/v1.34.13/pkg/registry/apps/deployment/strategy.go#L66-L73
	// https://github.com/kubernetes/kubernetes/blob/v1.34.13/pkg/apis/apps/v1/defaults.go#L34-L69
	addDefaults(metadata, object{"generation": json.Number("1")})
	addDefaults(document, object{"status": object{}})
	spec, _ := document["spec"].(object)
	addDefaults(spec, object{
		"strategy": object{
			"type": "RollingUpdate", "rollingUpdate": object{"maxSurge": "25%", "maxUnavailable": "25%"},
		},
		"revisionHistoryLimit":    json.Number("10"),
		"progressDeadlineSeconds": json.Number("600"),
	})
	template, _ := spec["template"].(object)
	DefaultDeploymentPodTemplate(template)
}

// DefaultDeploymentPodTemplate populates the native apps/v1 defaults common
// to Iori's digest-pinned dormant and ordinary workload templates.
func DefaultDeploymentPodTemplate(template map[string]any) {
	pod, _ := template["spec"].(object)
	// https://github.com/kubernetes/kubernetes/blob/v1.34.13/pkg/apis/core/v1/defaults.go#L77-L94
	// https://github.com/kubernetes/kubernetes/blob/v1.34.13/pkg/apis/core/v1/defaults.go#L202-L223
	addDefaults(pod, object{
		"dnsPolicy": "ClusterFirst", "restartPolicy": "Always", "schedulerName": "default-scheduler",
		"securityContext": object{}, "terminationGracePeriodSeconds": json.Number("30"),
	})
	// Conversion emits the deprecated alias alongside serviceAccountName.
	// https://github.com/kubernetes/kubernetes/blob/v1.34.13/pkg/apis/core/v1/conversion.go#L278-L287
	if serviceAccount := stringField(pod, "serviceAccountName"); serviceAccount != "" {
		addDefaults(pod, object{"serviceAccount": serviceAccount})
	}
	for _, field := range []string{"containers", "initContainers"} {
		containers, _ := pod[field].([]any)
		for _, value := range containers {
			container, _ := value.(object)
			addDefaults(container, object{
				"imagePullPolicy": "IfNotPresent", "resources": object{},
				"terminationMessagePath": "/dev/termination-log", "terminationMessagePolicy": "File",
			})
		}
	}
}

func templateSpec(document object) object {
	spec, _ := document["spec"].(object)
	template, _ := spec["template"].(object)
	pod, _ := template["spec"].(object)
	return pod
}

func stringField(value object, key string) string {
	text, _ := value[key].(string)
	return text
}

func addDefaults(value, defaults object) {
	if value == nil {
		return
	}
	for key, expected := range defaults {
		if _, present := value[key]; !present {
			value[key] = expected
		}
	}
}
