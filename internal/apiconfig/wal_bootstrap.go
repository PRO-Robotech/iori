// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

// ReadProjectedWALGenesisMaterial reads non-secret material mounted by Kubernetes.
func ReadProjectedWALGenesisMaterial(path string, limit int) ([]byte, error) {
	return readMaterial(path, limit, false)
}

// WALGenesisTokenFile returns a credential provider for a projected Kubernetes token.
func WALGenesisTokenFile(path string) (kubeobserve.CredentialProvider, error) {
	if !validMaterialPath(path) {
		return nil, errors.New("expected an absolute path to the Kubernetes identity token")
	}
	return effectTokenFile(path, true), nil
}
