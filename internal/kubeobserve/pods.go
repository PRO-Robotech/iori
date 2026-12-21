// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
)

// UID and ResourceVersion are opaque Kubernetes identifiers. Versions of a
// collection and of its individual objects serve different checks.
type UID string
type ResourceVersion string

type Snapshot struct {
	ResourceVersion ResourceVersion
	Pods            []Pod
}

// Pod holds the Kubernetes fields needed to join later owner and runtime
// observations. The matching namespace, labels and statuses alone do not prove
// workload ownership, admission, or what a container actually ran.
type Pod struct {
	Name                  string
	Namespace             string
	UID                   UID
	ResourceVersion       ResourceVersion
	OwnerReferences       []OwnerReference
	DeletionTimestamp     *time.Time
	NodeName              string
	ServiceAccountName    string
	HostNetwork           bool
	Phase                 PodPhase
	Ready                 ReadyCondition
	ContainerStatuses     []ContainerStatus
	InitContainerStatuses []ContainerStatus
}

type OwnerReference struct {
	APIVersion string
	Kind       string
	Name       string
	UID        UID
	Controller bool
}

type PodPhase string

const (
	PodPending   PodPhase = "Pending"
	PodRunning   PodPhase = "Running"
	PodSucceeded PodPhase = "Succeeded"
	PodFailed    PodPhase = "Failed"
	PodUnknown   PodPhase = "Unknown"
)

// The zero ReadyCondition means the API did not report a Ready condition.
type ReadyCondition string

const (
	ReadyTrue    ReadyCondition = "True"
	ReadyFalse   ReadyCondition = "False"
	ReadyUnknown ReadyCondition = "Unknown"
)

type ContainerState string

const (
	ContainerWaiting    ContainerState = "waiting"
	ContainerRunning    ContainerState = "running"
	ContainerTerminated ContainerState = "terminated"
)

// ContainerStatus retains the API's opaque runtime identity fields. In
// particular ImageID need not identify the OCI manifest.
type ContainerStatus struct {
	Name         string
	Image        string
	ImageID      string
	ContainerID  string
	Ready        bool
	RestartCount int32
	State        ContainerState
	RunningSince *time.Time
	Termination  *ContainerTermination
}

// ContainerTermination projects the kubelet's terminal observation for the
// current attempt. An incomplete or synthetic status may lack these fields.
type ContainerTermination struct {
	ContainerID string
	ExitCode    *int32
	Reason      string
	StartedAt   *time.Time
	FinishedAt  *time.Time
}

type podListJSON struct {
	ResourceVersion ResourceVersion
	Continue        string
	Items           []podJSON
}

func decodePodList(raw []byte) (podListJSON, error) {
	var page podListJSON
	var kind, version string
	var metadata json.RawMessage
	if !utf8.Valid(raw) {
		return podListJSON{}, ErrInvalidResponse
	}
	if err := readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "metadata": &metadata, "items": &page.Items,
	}); err != nil || version != "v1" || kind != "PodList" || page.Items == nil || len(page.Items) > pageSize {
		return podListJSON{}, ErrInvalidResponse
	}
	var remaining int64
	if err := readObject(metadata, map[string]any{
		"resourceVersion": &page.ResourceVersion, "continue": &page.Continue, "remainingItemCount": &remaining,
	}); err != nil || !validVersion(page.ResourceVersion) || remaining < 0 ||
		(page.Continue == "" && remaining != 0) ||
		(page.Continue != "" && !visibleASCII(page.Continue, maxContinueBytes)) {
		return podListJSON{}, ErrInvalidResponse
	}
	return page, nil
}

type podJSON struct {
	Pod
	labels podLabels
	podIP  string
}

func (pod *podJSON) UnmarshalJSON(raw []byte) error {
	return pod.decode(raw, false)
}

func (pod *podJSON) decode(raw []byte, requireType bool) error {
	var kind, version string
	var metadata, spec, status json.RawMessage
	if err := readObject(raw, map[string]any{
		"kind": &kind, "apiVersion": &version, "metadata": &metadata, "spec": &spec, "status": &status,
	}); err != nil || ((requireType || version != "") && version != "v1") ||
		((requireType || kind != "") && kind != "Pod") {
		return ErrInvalidResponse
	}
	if err := readObject(metadata, map[string]any{
		"name": &pod.Name, "namespace": &pod.Namespace, "uid": &pod.UID, "resourceVersion": &pod.ResourceVersion,
		"labels": &pod.labels, "ownerReferences": &pod.OwnerReferences, "deletionTimestamp": &pod.DeletionTimestamp,
	}); err != nil || !dnsSubdomain(pod.Name) || !nameform.OK(pod.Namespace) ||
		!visibleASCII(string(pod.UID), 512) || !validVersion(pod.ResourceVersion) || !validOwnerReferences(pod.OwnerReferences) {
		return ErrInvalidResponse
	}
	if err := readObject(spec, map[string]any{
		"nodeName": &pod.NodeName, "serviceAccountName": &pod.ServiceAccountName, "hostNetwork": &pod.HostNetwork,
	}); err != nil {
		return err
	}
	var conditions []podConditionJSON
	if err := readObject(status, map[string]any{
		"phase": &pod.Phase, "conditions": &conditions, "containerStatuses": &pod.ContainerStatuses,
		"initContainerStatuses": &pod.InitContainerStatuses, "podIP": &pod.podIP,
	}); err != nil || !validPhase(pod.Phase) || !uniqueContainerNames(pod.ContainerStatuses, pod.InitContainerStatuses) {
		return ErrInvalidResponse
	}
	for _, condition := range conditions {
		if condition.Type == "Ready" {
			if pod.Ready != "" {
				return ErrInvalidResponse
			}
			pod.Ready = condition.Status
		}
	}
	return nil
}

func (ref *OwnerReference) UnmarshalJSON(raw []byte) error {
	if err := readObject(raw, map[string]any{
		"apiVersion": &ref.APIVersion, "kind": &ref.Kind, "name": &ref.Name,
		"uid": &ref.UID, "controller": &ref.Controller,
	}); err != nil || !visibleASCII(ref.APIVersion, 512) || !visibleASCII(ref.Kind, 512) ||
		!visibleASCII(ref.Name, 512) || !visibleASCII(string(ref.UID), 512) {
		return ErrInvalidResponse
	}
	return nil
}

func validOwnerReferences(references []OwnerReference) bool {
	seen := make(map[UID]struct{}, len(references))
	var controller bool
	for _, ref := range references {
		if _, duplicate := seen[ref.UID]; duplicate || (controller && ref.Controller) {
			return false
		}
		seen[ref.UID] = struct{}{}
		controller = controller || ref.Controller
	}
	return true
}

type podConditionJSON struct {
	Type   string
	Status ReadyCondition
}

func (condition *podConditionJSON) UnmarshalJSON(raw []byte) error {
	if err := readObject(raw, map[string]any{"type": &condition.Type, "status": &condition.Status}); err != nil || condition.Type == "" {
		return ErrInvalidResponse
	}
	switch condition.Status {
	case ReadyTrue, ReadyFalse, ReadyUnknown:
		return nil
	default:
		return ErrInvalidResponse
	}
}

func (container *ContainerStatus) UnmarshalJSON(raw []byte) error {
	var ready *bool
	var restarts *int32
	var state json.RawMessage
	if err := readObject(raw, map[string]any{
		"name": &container.Name, "image": &container.Image, "imageID": &container.ImageID,
		"containerID": &container.ContainerID, "ready": &ready, "restartCount": &restarts, "state": &state,
	}); err != nil || !nameform.OK(container.Name) || ready == nil || restarts == nil || *restarts < 0 {
		return ErrInvalidResponse
	}
	container.Ready, container.RestartCount = *ready, *restarts
	if len(state) == 0 {
		return nil
	}
	var waiting, running, terminated json.RawMessage
	if err := readObject(state, map[string]any{"waiting": &waiting, "running": &running, "terminated": &terminated}); err != nil {
		return err
	}
	for _, candidate := range []struct {
		state ContainerState
		raw   json.RawMessage
	}{{ContainerWaiting, waiting}, {ContainerRunning, running}, {ContainerTerminated, terminated}} {
		if len(candidate.raw) == 0 {
			continue
		}
		if candidate.raw[0] != '{' || container.State != "" {
			return ErrInvalidResponse
		}
		container.State = candidate.state
	}
	if container.State == ContainerRunning {
		return readObject(running, map[string]any{"startedAt": &container.RunningSince})
	}
	if container.State == ContainerTerminated {
		exit := new(ContainerTermination)
		container.Termination = exit
		return readObject(terminated, map[string]any{
			"containerID": &exit.ContainerID, "exitCode": &exit.ExitCode, "reason": &exit.Reason,
			"startedAt": &exit.StartedAt, "finishedAt": &exit.FinishedAt,
		})
	}
	return nil
}

func uniqueContainerNames(groups ...[]ContainerStatus) bool {
	seen := make(map[string]struct{})
	for _, group := range groups {
		for _, container := range group {
			if _, duplicate := seen[container.Name]; duplicate {
				return false
			}
			seen[container.Name] = struct{}{}
		}
	}
	return true
}

func validPhase(phase PodPhase) bool {
	switch phase {
	case "", PodPending, PodRunning, PodSucceeded, PodFailed, PodUnknown:
		return true
	default:
		return false
	}
}

func validVersion(version ResourceVersion) bool {
	return version != "0" && visibleASCII(string(version), 512)
}

func visibleASCII(value string, limit int) bool {
	if value == "" || len(value) > limit {
		return false
	}
	for i := range len(value) {
		if value[i] <= ' ' || value[i] > '~' {
			return false
		}
	}
	return true
}

type podLabels map[string]string

func (labels *podLabels) UnmarshalJSON(raw []byte) error {
	*labels = make(podLabels)
	return readMembers(raw, func(key string, value json.RawMessage) error {
		var text string
		if bytes.Equal(value, []byte("null")) || json.Unmarshal(value, &text) != nil {
			return ErrInvalidResponse
		}
		(*labels)[key] = text
		return nil
	})
}

// readObject projects only the named properties. Kubernetes can add fields
// outside this projection, so skip unknown ones without storing their values.
func readObject(raw []byte, fields map[string]any) error {
	return readMembers(raw, func(key string, value json.RawMessage) error {
		field, projected := fields[key]
		if !projected {
			for expected := range fields {
				if strings.EqualFold(key, expected) {
					return ErrInvalidResponse
				}
			}
			return nil
		}
		_, optionalTimestamp := field.(**time.Time)
		if (bytes.Equal(value, []byte("null")) && !optionalTimestamp) || json.Unmarshal(value, field) != nil {
			return ErrInvalidResponse
		}
		return nil
	})
}

func readMembers(raw []byte, visit func(string, json.RawMessage) error) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return ErrInvalidResponse
	}
	seen := make(map[string]struct{})
	var value json.RawMessage
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return ErrInvalidResponse
		}
		if _, duplicate := seen[key]; duplicate {
			return ErrInvalidResponse
		}
		seen[key] = struct{}{}
		if dec.Decode(&value) != nil || visit(key, value) != nil {
			return ErrInvalidResponse
		}
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('}') {
		return ErrInvalidResponse
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrInvalidResponse
	}
	return nil
}
