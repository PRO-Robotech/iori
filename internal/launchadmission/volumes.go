// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"encoding/json"
	"errors"
	"strings"
)

// A Kubernetes Volume and a projected source each contain one source field.
// Keeping their complete field sets lets the gate reject mixed and new sources.
type volume map[string]json.RawMessage

type volumeMount struct {
	Name        string `json:"name"`
	Path        string `json:"mountPath"`
	ReadOnly    *bool  `json:"readOnly,omitempty"`
	SubPath     string `json:"subPath"`
	SubPathExpr string `json:"subPathExpr"`
	Propagation string `json:"mountPropagation"`
	Recursive   string `json:"recursiveReadOnly"`
}

func (m volumeMount) exact(expected string, readOnly bool) bool {
	return m.Path == expected && isTrue(m.ReadOnly) == readOnly &&
		m.SubPath == "" && m.SubPathExpr == "" &&
		(m.Propagation == "" || m.Propagation == "None") &&
		(m.Recursive == "" || m.Recursive == "Disabled")
}

func checkVolumes(items []volume, injected bool, tlsSecret string) (map[string]volume, error) {
	volumes := make(map[string]volume, len(items))
	for _, v := range items {
		var name string
		if len(v) != 2 || json.Unmarshal(v["name"], &name) != nil ||
			!namespaceName.MatchString(name) || volumes[name] != nil {
			return nil, errors.New("invalid or duplicate Pod volume")
		}
		volumes[name] = v
		switch name {
		case launcherVolume:
			if !emptyDir(v, "") {
				return nil, errors.New("launcher volume must be a dedicated emptyDir")
			}
		case authVolume:
			if !singleTokenProjection(v) {
				return nil, errors.New("Vault authentication requires a single dedicated token projection")
			}
		case secretsVolume, homeVolume:
			if !injected || !emptyDir(v, "Memory") {
				return nil, errors.New("Vault Agent storage must be a dedicated memory emptyDir")
			}
		case tlsVolume:
			var source *struct {
				SecretName string `json:"secretName"`
			}
			if !injected || tlsSecret == "" || json.Unmarshal(v["secret"], &source) != nil ||
				source == nil || source.SecretName != tlsSecret {
				return nil, errors.New("Vault TLS volume does not match the configured Agent TLS secret")
			}
		default:
			if strings.HasPrefix(name, "vault-secrets-") || name == "home-sidecar" ||
				!ordinaryVolume(v) {
				return nil, errors.New("unexpected volume source in the managed profile")
			}
		}
	}
	if volumes[launcherVolume] == nil || volumes[authVolume] == nil ||
		(injected && (volumes[secretsVolume] == nil || volumes[homeVolume] == nil ||
			(tlsSecret != "" && volumes[tlsVolume] == nil))) {
		return nil, errors.New("missing a required launcher or Vault volume")
	}
	return volumes, nil
}

func emptyDir(v volume, medium string) bool {
	var source *struct {
		Medium string `json:"medium"`
	}
	return json.Unmarshal(v["emptyDir"], &source) == nil && source != nil && source.Medium == medium
}

type projectedVolume struct {
	Sources []map[string]json.RawMessage `json:"sources"`
}

func singleTokenProjection(v volume) bool {
	var p projectedVolume
	if json.Unmarshal(v["projected"], &p) != nil || len(p.Sources) != 1 || len(p.Sources[0]) != 1 {
		return false
	}
	var token struct {
		Audience string `json:"audience"`
		Path     string `json:"path"`
	}
	return json.Unmarshal(p.Sources[0]["serviceAccountToken"], &token) == nil &&
		token.Path == "token" && token.Audience != "" && strings.TrimSpace(token.Audience) == token.Audience
}

func ordinaryVolume(v volume) bool {
	for _, source := range []string{"configMap", "downwardAPI", "secret", "emptyDir", "image"} {
		if v[source] != nil {
			return true
		}
	}
	var p projectedVolume
	if json.Unmarshal(v["projected"], &p) != nil || len(p.Sources) == 0 {
		return false
	}
	for _, source := range p.Sources {
		if len(source) != 1 ||
			(source["configMap"] == nil && source["downwardAPI"] == nil && source["secret"] == nil &&
				source["clusterTrustBundle"] == nil) {
			return false
		}
	}
	return true
}

func checkMounts(c container, volumes map[string]volume) error {
	if len(c.Devices) != 0 {
		return errors.New("block devices are outside the managed profile")
	}
	paths := make(map[string]struct{}, len(c.Mounts))
	for _, mount := range c.Mounts {
		if volumes[mount.Name] == nil || !absoluteClean(mount.Path) ||
			(mount.Propagation != "" && mount.Propagation != "None") {
			return errors.New("invalid or unsafe volume mount")
		}
		if _, duplicate := paths[mount.Path]; duplicate {
			return errors.New("duplicate mount path in the managed profile")
		}
		paths[mount.Path] = struct{}{}
	}
	return nil
}

func checkCarrierMounts(c container, volumes map[string]volume, normalize bool) (int, error) {
	if err := checkMounts(c, volumes); err != nil {
		return -1, err
	}
	output := false
	vaultIndex := -1
	for i, mount := range c.Mounts {
		switch {
		case mount.Name == launcherVolume && mount.exact(carrierPath, false):
			output = true
		case normalize && mount.Name == secretsVolume && mount.exact(secretsPath, false):
			vaultIndex = i
		default:
			return -1, errors.New("launcher carrier has an unexpected mount")
		}
	}
	if !output {
		return -1, errors.New("launcher carrier requires writable /out")
	}
	return vaultIndex, nil
}

func checkAppMounts(c container, volumes map[string]volume, injected, normalize bool) (int, error) {
	if err := checkMounts(c, volumes); err != nil {
		return -1, err
	}
	launcher := false
	vaultIndex := -1
	for i, mount := range c.Mounts {
		switch mount.Name {
		case launcherVolume:
			if !mount.exact(launcherPath, true) {
				return -1, errors.New("application launcher mount must be dedicated and read-only")
			}
			launcher = true
		case secretsVolume:
			if !injected || !mount.exact(secretsPath, isTrue(mount.ReadOnly)) ||
				(!normalize && !isTrue(mount.ReadOnly)) {
				return -1, errors.New("application Vault mount must be dedicated and read-only")
			}
			vaultIndex = i
		case authVolume, homeVolume, tlsVolume:
			return -1, errors.New("application can access Vault Agent credentials or configuration")
		default:
			for _, protected := range []string{carrierPath, launcherPath, secretsPath, authPath, kubeAuthPath, homePath, tlsPath} {
				if overlaps(mount.Path, protected) {
					return -1, errors.New("application volume overlaps a protected mount")
				}
			}
		}
	}
	if !launcher || (injected && vaultIndex < 0) {
		return -1, errors.New("missing a required application launcher or Vault mount")
	}
	return vaultIndex, nil
}

func checkAgentMounts(c container, volumes map[string]volume, tls bool) error {
	if err := checkMounts(c, volumes); err != nil {
		return err
	}
	type expectedMount struct {
		path     string
		readOnly bool
	}
	expected := map[string]expectedMount{
		authVolume:    {path: authPath, readOnly: true},
		secretsVolume: {path: secretsPath},
		homeVolume:    {path: homePath},
	}
	if tls {
		expected[tlsVolume] = expectedMount{path: tlsPath, readOnly: true}
	}
	for _, mount := range c.Mounts {
		want, ok := expected[mount.Name]
		if !ok || !mount.exact(want.path, want.readOnly) {
			return errors.New("Vault Agent has an unexpected mount")
		}
		delete(expected, mount.Name)
	}
	if len(expected) != 0 {
		return errors.New("Vault Agent is missing a required render, authentication or TLS mount")
	}
	return nil
}
