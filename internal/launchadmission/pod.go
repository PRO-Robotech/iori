// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"encoding/json"
	"slices"
)

const (
	carrierName    = "iori-launch-init"
	appName        = "app"
	launcherVolume = "launcher-bin"
	carrierPath    = "/out"
	launcherPath   = "/opt/iori-launch-bin"
	vaultPrefix    = "vault.hashicorp.com/"
)

type pod struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name        string              `json:"name,omitempty"`
		Namespace   string              `json:"namespace"`
		UID         string              `json:"uid"`
		Labels      map[string]string   `json:"labels,omitempty"`
		Annotations map[string]string   `json:"annotations"`
		Owners      []podOwnerReference `json:"ownerReferences,omitempty"`
	} `json:"metadata"`
	Spec struct {
		Containers       []container       `json:"containers"`
		InitContainers   []container       `json:"initContainers"`
		Ephemeral        []json.RawMessage `json:"ephemeralContainers"`
		Volumes          []volume          `json:"volumes"`
		AutomountToken   *bool             `json:"automountServiceAccountToken"`
		EnableLinks      *bool             `json:"enableServiceLinks,omitempty"`
		ServiceAccount   string            `json:"serviceAccountName"`
		ServiceAccountV1 string            `json:"serviceAccount"`
		RuntimeClass     string            `json:"runtimeClassName,omitempty"`
		RestartPolicy    string            `json:"restartPolicy,omitempty"`
		NodeName         string            `json:"nodeName,omitempty"`
		HostNetwork      bool              `json:"hostNetwork,omitempty"`
		HostPID          bool              `json:"hostPID"`
		HostIPC          bool              `json:"hostIPC"`
		ShareProcess     bool              `json:"shareProcessNamespace"`
		ResourceClaims   []json.RawMessage `json:"resourceClaims,omitempty"`
		SecurityContext  securityContext   `json:"securityContext"`
		OS               struct {
			Name string `json:"name"`
		} `json:"os"`
	} `json:"spec"`
}

type container struct {
	Name              string                       `json:"name"`
	Image             string                       `json:"image"`
	Command           []string                     `json:"command"`
	Args              []string                     `json:"args"`
	WorkingDir        string                       `json:"workingDir"`
	SecurityContext   securityContext              `json:"securityContext"`
	Mounts            []volumeMount                `json:"volumeMounts"`
	Devices           []json.RawMessage            `json:"volumeDevices"`
	Resources         map[string]json.RawMessage   `json:"resources,omitempty"`
	Environment       []envVar                     `json:"env"`
	EnvironmentFrom   []map[string]json.RawMessage `json:"envFrom"`
	Lifecycle         *json.RawMessage             `json:"lifecycle"`
	ReadinessProbe    map[string]json.RawMessage   `json:"readinessProbe,omitempty"`
	StartupProbe      *json.RawMessage             `json:"startupProbe,omitempty"`
	LivenessProbe     *json.RawMessage             `json:"livenessProbe,omitempty"`
	TerminationPath   string                       `json:"terminationMessagePath,omitempty"`
	TerminationPolicy string                       `json:"terminationMessagePolicy,omitempty"`
	RestartPolicy     string                       `json:"restartPolicy"`
	RestartPolicyRule []json.RawMessage            `json:"restartPolicyRules"`
	Stdin             bool                         `json:"stdin"`
	StdinOnce         bool                         `json:"stdinOnce,omitempty"`
	TTY               bool                         `json:"tty"`
}

type securityContext struct {
	Privileged   bool   `json:"privileged"`
	Escalation   *bool  `json:"allowPrivilegeEscalation"`
	ReadOnlyRoot *bool  `json:"readOnlyRootFilesystem"`
	NonRoot      *bool  `json:"runAsNonRoot"`
	User         int64  `json:"runAsUser"`
	Group        int64  `json:"runAsGroup"`
	FSGroup      int64  `json:"fsGroup,omitempty"`
	ProcMount    string `json:"procMount"`
	Capabilities struct {
		Add  []string `json:"add"`
		Drop []string `json:"drop"`
	} `json:"capabilities"`
	Seccomp struct {
		Type string `json:"type"`
	} `json:"seccompProfile"`
}

func (s securityContext) isolated() bool {
	return !s.Privileged && len(s.Capabilities.Add) == 0 &&
		(s.ProcMount == "" || s.ProcMount == "Default")
}

func (s securityContext) lockedDown(podSeccomp string) bool {
	profile := s.Seccomp.Type
	if profile == "" {
		profile = podSeccomp
	}
	return s.isolated() && s.User > 0 && s.Group > 0 && isTrue(s.NonRoot) &&
		isFalse(s.Escalation) && isTrue(s.ReadOnlyRoot) &&
		slices.Contains(s.Capabilities.Drop, "ALL") &&
		(profile == "RuntimeDefault" || profile == "Localhost")
}

func (c container) installer(image, seccomp string) bool {
	defaultEntrypoint := len(c.Command) == 0 && len(c.Args) == 0
	explicitEntrypoint := slices.Equal(c.Command, []string{"/iori-launch"}) &&
		slices.Equal(c.Args, []string{"--install"})
	explicitArgv := slices.Equal(c.Command, []string{"/iori-launch", "--install"}) && len(c.Args) == 0
	return c.Image == image && (defaultEntrypoint || explicitEntrypoint || explicitArgv) &&
		c.WorkingDir == "" && len(c.Environment) == 0 && len(c.EnvironmentFrom) == 0 &&
		c.oneShot() && c.SecurityContext.lockedDown(seccomp)
}

func (c container) oneShot() bool {
	return c.Lifecycle == nil && !c.Stdin && !c.TTY && c.RestartPolicy == "" &&
		len(c.RestartPolicyRule) == 0
}

func (c container) app() bool {
	return c.Name == appName && pinnedImage(c.Image) && c.SecurityContext.isolated() &&
		slices.Equal(c.Command, []string{launcherPath + "/iori-launch"}) && !hasSecretEnv(c)
}

func (p pod) workloadIsolated() bool {
	spec := p.Spec
	return isFalse(spec.AutomountToken) && spec.ServiceAccount != "" && spec.ServiceAccount != "default" &&
		(spec.ServiceAccountV1 == "" || spec.ServiceAccountV1 == spec.ServiceAccount) &&
		!spec.HostPID && !spec.HostIPC && !spec.ShareProcess && len(spec.Ephemeral) == 0 &&
		(spec.OS.Name == "" || spec.OS.Name == "linux")
}

func isTrue(v *bool) bool  { return v != nil && *v }
func isFalse(v *bool) bool { return v != nil && !*v }

type envVar struct {
	Name      string                     `json:"name"`
	Value     *string                    `json:"value,omitempty"`
	ValueFrom map[string]json.RawMessage `json:"valueFrom,omitempty"`
}

func hasSecretEnv(c container) bool {
	for _, source := range c.EnvironmentFrom {
		if _, ok := source["secretRef"]; ok {
			return true
		}
	}
	for _, env := range c.Environment {
		if _, ok := env.ValueFrom["secretKeyRef"]; ok {
			return true
		}
	}
	return false
}
