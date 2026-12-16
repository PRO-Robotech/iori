// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
)

const (
	carrierName    = "iori-launch-init"
	appName        = "app"
	agentName      = "vault-agent-init"
	launcherVolume = "launcher-bin"
	carrierPath    = "/out"
	launcherPath   = "/opt/iori-launch-bin"
	secretsVolume  = "vault-secrets"
	secretsPath    = "/vault/secrets"
	authVolume     = "vault-auth"
	authPath       = "/var/run/secrets/vault.hashicorp.com/serviceaccount"
	kubeAuthPath   = "/var/run/secrets/kubernetes.io/serviceaccount"
	homeVolume     = "home-init"
	homePath       = "/home/vault"
	tlsVolume      = "vault-tls-secrets"
	tlsPath        = "/vault/tls"
	vaultPrefix    = "vault.hashicorp.com/"
	agentStatus    = vaultPrefix + "agent-inject-status"

	// These are emitted by the stock Vault Injector v1.7.6 init container.
	agentCommandArg = "echo ${VAULT_CONFIG?} | base64 -d > /home/vault/config.json && vault agent -config=/home/vault/config.json"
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

func (c container) agent(image, seccomp string, templates, annotations map[string]string) bool {
	return c.Image == image && c.oneShot() && c.WorkingDir == "" &&
		slices.Equal(c.Command, []string{"/bin/sh", "-ec"}) &&
		slices.Equal(c.Args, []string{agentCommandArg}) && c.SecurityContext.lockedDown(seccomp) &&
		len(c.EnvironmentFrom) == 0 && stockAgentEnv(c.Environment, templates, annotations)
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

func (p pod) check(carrierImage, vaultAgentImage string, mutate bool) ([]patchOperation, error) {
	spec := p.Spec
	if !p.workloadIsolated() {
		return nil, errors.New("Pod isolation or workload ServiceAccount does not match the managed profile")
	}
	carrierIndex := slices.IndexFunc(spec.InitContainers, func(c container) bool { return c.Name == carrierName })
	agentIndex := slices.IndexFunc(spec.InitContainers, func(c container) bool { return c.Name == agentName })
	if len(spec.Containers) != 1 || !spec.Containers[0].app() || carrierIndex < 0 ||
		!spec.InitContainers[carrierIndex].installer(carrierImage, spec.SecurityContext.Seccomp.Type) {
		return nil, errors.New("application or launcher carrier does not match the managed profile")
	}
	templates, valid := bindingTemplates(spec.Containers[0].Args, p.Metadata.Annotations)
	if !valid {
		return nil, errors.New("Vault binding arguments and render templates do not match the managed profile")
	}

	injection, present := p.Metadata.Annotations[agentStatus]
	agentImageOverride, imageOverridden := p.Metadata.Annotations[vaultPrefix+"agent-image"]
	if (present && injection != "injected") || (imageOverridden && agentImageOverride != vaultAgentImage) ||
		!safeAnnotations(p.Metadata.Annotations) {
		return nil, errors.New("Vault Injector annotations do not match the managed profile")
	}
	if present {
		if len(spec.InitContainers) != 2 || agentIndex < 0 ||
			!spec.InitContainers[agentIndex].agent(vaultAgentImage, spec.SecurityContext.Seccomp.Type, templates, p.Metadata.Annotations) {
			return nil, errors.New("expected the stock Vault Agent init container")
		}
	} else if !mutate || len(spec.InitContainers) != 1 {
		return nil, errors.New("expected a complete Vault Injector mutation")
	}

	tlsSecret := p.Metadata.Annotations[vaultPrefix+"tls-secret"]
	volumes, err := checkVolumes(spec.Volumes, present, tlsSecret)
	if err != nil {
		return nil, err
	}
	carrierVaultIndex, err := checkCarrierMounts(spec.InitContainers[carrierIndex], volumes, present && mutate)
	if err != nil {
		return nil, err
	}
	appVaultIndex, err := checkAppMounts(spec.Containers[0], volumes, present, mutate)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, nil
	}
	if err := checkAgentMounts(spec.InitContainers[agentIndex], volumes, tlsSecret != ""); err != nil {
		return nil, err
	}
	if !mutate {
		return nil, nil
	}
	return normalizeMounts(carrierIndex, carrierVaultIndex, appVaultIndex, spec.Containers[0].Mounts[appVaultIndex]), nil
}

func safeAnnotations(annotations map[string]string) bool {
	for key, expected := range map[string]string{
		"agent-inject":                            "true",
		"agent-pre-populate-only":                 "true",
		"agent-inject-containers":                 appName,
		"agent-service-account-token-volume-name": authVolume,
	} {
		if annotations[vaultPrefix+key] != expected {
			return false
		}
	}
	for key, expected := range map[string]string{
		"agent-pre-populate":            "true",
		"agent-inject-token":            "false",
		"agent-set-security-context":    "true",
		"agent-share-process-namespace": "false",
		"agent-cache-enable":            "false",
		"auth-type":                     "kubernetes",
		"tls-skip-verify":               "false",
		"secret-volume-path":            secretsPath,
	} {
		if value, set := annotations[vaultPrefix+key]; set && value != expected {
			return false
		}
	}
	for _, key := range []string{
		"agent-configmap", "agent-copy-volume-mounts", "agent-extra-secret",
		"agent-init-json-patch", "agent-json-patch", "agent-inject-command", "namespace", "proxy-address",
	} {
		if annotations[vaultPrefix+key] != "" {
			return false
		}
	}
	for key, value := range annotations {
		if strings.HasPrefix(key, vaultPrefix+"agent-inject-command-") ||
			strings.HasPrefix(key, vaultPrefix+"auth-config-") ||
			(strings.HasPrefix(key, vaultPrefix+"secret-volume-path-") && value != secretsPath) {
			return false
		}
	}
	return true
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

// Vault Injector v1.7.6 with inline config emits these downward API fields
// and literal variables. The profile authority owns Vault access and bindings.
func stockAgentEnv(envs []envVar, templates, annotations map[string]string) bool {
	downward := map[string]string{
		"NAMESPACE": "metadata.namespace",
		"HOST_IP":   "status.hostIP",
		"POD_IP":    "status.podIP",
	}
	seen := make(map[string]struct{}, len(envs))
	for _, env := range envs {
		if _, duplicate := seen[env.Name]; duplicate {
			return false
		}
		seen[env.Name] = struct{}{}
		if field, ok := downward[env.Name]; ok {
			if !env.fieldRef(field) {
				return false
			}
			delete(downward, env.Name)
			continue
		}
		switch env.Name {
		case "VAULT_CONFIG":
			if env.Value == nil || len(env.ValueFrom) != 0 || !stockAgentTemplates(*env.Value, templates, annotations) {
				return false
			}
		case "GOMAXPROCS", "VAULT_CLIENT_TIMEOUT", "VAULT_MAX_RETRIES",
			"VAULT_LOG_LEVEL", "VAULT_LOG_FORMAT":
			if env.Value == nil || *env.Value == "" || len(env.ValueFrom) != 0 {
				return false
			}
		default:
			return false
		}
	}
	_, configured := seen["VAULT_CONFIG"]
	return configured && len(downward) == 0
}

func (env envVar) fieldRef(path string) bool {
	if env.Value != nil || len(env.ValueFrom) != 1 {
		return false
	}
	var ref struct {
		Version string `json:"apiVersion"`
		Path    string `json:"fieldPath"`
	}
	return json.Unmarshal(env.ValueFrom["fieldRef"], &ref) == nil &&
		(ref.Version == "" || ref.Version == "v1") && ref.Path == path
}

func overlaps(a, b string) bool {
	return a == b || a == "/" || b == "/" ||
		strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func absoluteClean(p string) bool {
	return path.IsAbs(p) && path.Clean(p) == p && !strings.ContainsRune(p, 0)
}
