// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type ClosedWALBootstrapConfig struct {
	Origin, CAFile, TokenFile            string
	Namespace, Name, InstallationID, UID string
	Profile                              walauthority.Profile
}

func VerifyInitialClosedWALAdmission(ctx context.Context, config ClosedWALBootstrapConfig) (kubeobserve.ClosedWALBootstrap, error) {
	credentials, err := WALGenesisTokenFile(config.TokenFile)
	if err != nil {
		return kubeobserve.ClosedWALBootstrap{}, err
	}
	roots, err := LoadRoots(config.CAFile)
	if err != nil {
		return kubeobserve.ClosedWALBootstrap{}, err
	}
	return kubeobserve.VerifyInitialClosedWALAdmission(ctx, kubeobserve.WALAdmissionConfig{
		Origin: config.Origin, RootCAs: roots, Namespace: config.Namespace, Name: config.Name, InstallationID: config.InstallationID,
		UID: config.UID, Profile: config.Profile, Timeout: 30 * time.Second, Credentials: credentials,
	})
}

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
