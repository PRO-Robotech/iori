// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"encoding/json"
	"slices"

	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
)

// ProtectedJobTemplateKubernetesVersion identifies the native Job template
// defaulting and conversion rules modeled here. The owner pins this version
// and an installation with no mutating admission on Job templates.
const (
	ProtectedJobTemplateKubernetesVersion     = "v1.34.13+k3s1"
	ProtectedKindJobTemplateKubernetesVersion = "v1.37.0"
)

// ExpectedProtectedJobTemplateDigest derives the full native batch/v1 Job
// PodTemplate commitment from the sealed protected renderer output and the
// UID allocated by Kubernetes. The owner independently selects the sealed
// template and verifies its OCI manifest before using this check.
func ExpectedProtectedJobTemplateDigest(sealed json.RawMessage, ticket jobledger.Ticket, jobUID string) (string, error) {
	if !validTicket(ticket) || !jwsv1.ValidJTI(jobUID) {
		return "", jobledger.ErrDenied
	}
	canonical, ok := canonicalObject(sealed, maxPlanTemplate)
	if !ok || sha256Digest(canonical) != ticket.ChangeDigest {
		return "", jobledger.ErrDenied
	}
	launch, ok := jobadmission.ReadProtectedTemplate(canonical, ticket.Key.Address.ApplicationID)
	if !ok || !protectedPair(launch, ticket.Pair) {
		return "", jobledger.ErrDenied
	}
	var template struct {
		Metadata json.RawMessage `json:"metadata"`
		Spec     json.RawMessage `json:"spec"`
	}
	if !decodeObject(canonical, &template, "metadata", "spec") {
		return "", jobledger.ErrDenied
	}
	template.Metadata, ok = protectedJobNativeMetadata(template.Metadata, ticket.Slot.Name, jobUID)
	if !ok {
		return "", jobledger.ErrDenied
	}
	template.Spec, ok = protectedJobNativeSpec(template.Spec)
	if !ok {
		return "", jobledger.ErrDenied
	}
	native, err := json.Marshal(template)
	if err != nil {
		return "", jobledger.ErrUnavailable
	}
	digest, ok := exactTemplateDigest(native)
	if !ok {
		return "", jobledger.ErrUnavailable
	}
	return digest, nil
}

type templateFields map[string]json.RawMessage

func protectedJobNativeMetadata(raw json.RawMessage, name, uid string) (json.RawMessage, bool) {
	var metadata templateFields
	var labels templateFields
	if !decodeObject(raw, &metadata, "labels", "annotations") || json.Unmarshal(metadata["labels"], &labels) != nil || len(labels) == 0 {
		return nil, false
	}
	// The native Job strategy supplies both legacy and current selector labels.
	// Their values are server assignments and cannot occur in the sealed render.
	for key, value := range map[string]string{
		"job-name": name, "batch.kubernetes.io/job-name": name,
		"controller-uid": uid, "batch.kubernetes.io/controller-uid": uid,
	} {
		if _, exists := labels[key]; exists {
			return nil, false
		}
		labels[key] = json.RawMessage(`"` + value + `"`)
	}
	encoded, err := json.Marshal(labels)
	if err != nil {
		return nil, false
	}
	metadata["labels"] = encoded
	// ObjectMeta's omitzero tag omits the template's zero creation timestamp.
	// Only the Job itself is timestamped.
	encoded, err = json.Marshal(metadata)
	return encoded, err == nil
}

func protectedJobNativeSpec(raw json.RawMessage) (json.RawMessage, bool) {
	var pod templateFields
	if !decodeObject(raw, &pod, "volumes", "initContainers", "containers", "serviceAccountName",
		"automountServiceAccountToken", "enableServiceLinks", "os", "nodeSelector", "securityContext", "runtimeClassName", "restartPolicy") ||
		!bytes.Equal(pod["volumes"], []byte(`[{"emptyDir":{},"name":"launcher-bin"}]`)) ||
		!bytes.Equal(pod["os"], []byte(`{"name":"linux"}`)) || !bytes.Equal(pod["enableServiceLinks"], []byte(`false`)) {
		return nil, false
	}
	for _, list := range []struct {
		field, name, mount string
	}{
		{"initContainers", "iori-launch-init", `[{"mountPath":"/out","name":"launcher-bin"}]`},
		{"containers", "app", `[{"mountPath":"/opt/iori-launch-bin","name":"launcher-bin","readOnly":true}]`},
	} {
		containers, ok := protectedJobNativeContainer(pod[list.field], list.name, list.mount)
		if !ok {
			return nil, false
		}
		pod[list.field] = containers
	}
	// The installed Job defaulting calls SetDefaults_PodSpec. Conversion back
	// to v1 copies serviceAccountName to its deprecated alias.
	pod["dnsPolicy"] = json.RawMessage(`"ClusterFirst"`)
	pod["schedulerName"] = json.RawMessage(`"default-scheduler"`)
	pod["terminationGracePeriodSeconds"] = json.RawMessage(`30`)
	pod["serviceAccount"] = pod["serviceAccountName"]
	encoded, err := json.Marshal(pod)
	return encoded, err == nil
}

func protectedJobNativeContainer(raw json.RawMessage, name, mount string) (json.RawMessage, bool) {
	var containers []json.RawMessage
	var container templateFields
	if json.Unmarshal(raw, &containers) != nil || len(containers) != 1 ||
		!decodeObject(containers[0], &container, "name", "image", "command", "args", "securityContext", "volumeMounts") ||
		!bytes.Equal(container["name"], []byte(`"`+name+`"`)) || !bytes.Equal(container["volumeMounts"], []byte(mount)) {
		return nil, false
	}
	var image string
	if json.Unmarshal(container["image"], &image) != nil {
		return nil, false
	}
	if _, err := spec.ParseImage(image); err != nil {
		return nil, false
	}
	if name == "iori-launch-init" {
		var command, args []string
		if json.Unmarshal(container["command"], &command) != nil || json.Unmarshal(container["args"], &args) != nil ||
			!slices.Equal(command, []string{"/iori-launch"}) || !slices.Equal(args, []string{"--install"}) {
			return nil, false
		}
	}
	// Digest-only images default to IfNotPresent. The native v1 Container
	// also serializes its empty ResourceRequirements and termination defaults.
	container["imagePullPolicy"] = json.RawMessage(`"IfNotPresent"`)
	container["terminationMessagePath"] = json.RawMessage(`"/dev/termination-log"`)
	container["terminationMessagePolicy"] = json.RawMessage(`"File"`)
	container["resources"] = json.RawMessage(`{}`)
	encoded, err := json.Marshal([]templateFields{container})
	return encoded, err == nil
}
