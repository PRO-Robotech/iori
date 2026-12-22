// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"errors"

	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

// Paths come from the chart. A public readback can confirm a binding but it
// cannot choose a local file, a different ServiceAccount or a new audience.
type projectionKubernetesAuth struct {
	MetadataTokenFile string `json:"metadataTokenFile"`
	ProfileTokenFile  string `json:"profileTokenFile"`
	resolved          *vaultprojection.OpenBaoKubernetesAuth
}

func (p projectionKubernetesAuth) validFiles(mode string) bool {
	mount := "/run/iori/vault-projection-" + mode + "/"
	return p.MetadataTokenFile == mount+"metadata.jwt" && p.ProfileTokenFile == mount+"profile.jwt"
}

func (r openBaoProjectionReadback) resolveKubernetesAuth(stage string, files *projectionKubernetesAuth, pin [sha256.Size]byte) (*vaultprojection.OpenBaoKubernetesAuth, error) {
	invalid := errors.New("OpenBao projection requires the installed Kubernetes roles, audiences and service accounts")
	if r.Version != 3 || r.AuthMount != "k8s-kind" || len(r.Workloads) != 2 || len(r.Subjects) != 0 ||
		pin == ([sha256.Size]byte{}) || (stage != "proof" && stage != "reconcile") ||
		files == nil || !files.validFiles(stage) {
		return nil, invalid
	}
	access := &vaultprojection.OpenBaoKubernetesAuth{AuthMount: r.AuthMount,
		ServerSPKISHA256: pin, ReadProjectedToken: readProjectedKubernetesToken}
	for mode, account := range map[string]string{"proof": "iori-api", "reconcile": "iori-vault-projection-reconcile"} {
		pair := r.Workloads[mode]
		for index, role := range []openBaoProjectionReadbackRole{pair.Metadata, pair.ProfileRead} {
			name := "iori-projection-" + mode + "-" + [...]string{"metadata", "profile"}[index]
			expected := openBaoProjectionReadbackRole{Role: name, Policy: name, Namespace: "prt-iori",
				ServiceAccount: account, Audience: "vault://prt-iori/" + name}
			if role != expected {
				return nil, invalid
			}
			if stage != mode {
				continue
			}
			binding := vaultprojection.OpenBaoKubernetesRole{Role: name, Policy: name, Audience: role.Audience,
				ServiceAccountNamespace: role.Namespace, ServiceAccountName: account}
			if index == 0 {
				binding.TokenFile = files.MetadataTokenFile
				access.Metadata = binding
			} else {
				binding.TokenFile = files.ProfileTokenFile
				access.ProfileRead = binding
			}
		}
	}
	return access, nil
}
