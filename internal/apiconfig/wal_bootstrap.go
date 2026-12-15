// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type ClosedWALBootstrapConfig struct {
	Origin, CAFile, TokenFile            string
	Namespace, Name, InstallationID, UID string
}

func VerifyInitialClosedWALAdmission(ctx context.Context, config ClosedWALBootstrapConfig) (kubeobserve.ClosedWALBootstrap, error) {
	if !validMaterialPath(config.TokenFile) {
		return kubeobserve.ClosedWALBootstrap{}, errors.New("expected an absolute path to the Kubernetes identity token")
	}
	roots, err := LoadRoots(config.CAFile)
	if err != nil {
		return kubeobserve.ClosedWALBootstrap{}, err
	}
	return kubeobserve.VerifyInitialClosedWALAdmission(ctx, kubeobserve.WALAdmissionConfig{
		Origin: config.Origin, RootCAs: roots, Namespace: config.Namespace, Name: config.Name, InstallationID: config.InstallationID,
		UID: config.UID, Timeout: 30 * time.Second, Credentials: effectTokenFile(config.TokenFile, true),
	})
}
