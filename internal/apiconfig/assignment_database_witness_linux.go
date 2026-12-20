//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func (w *loadedAssignmentInstallationWorkload) openDatabaseWriterDirectoryTransport(kubePin [sha256.Size]byte,
	pinRecordUID string,
) (func(context.Context) (ownerhttp.Config, error), error) {
	if w.effectCredential == nil || !jwsv1.ValidJTI(pinRecordUID) {
		return nil, errors.New("database writer directory needs the installed controller and API certificate pin record")
	}
	kube := w.embedded.effect.Kubernetes
	roots, err := LoadRoots(kube.CAFile)
	if err != nil {
		return nil, err
	}
	kubeTransport, err := dbordereffect.NewCNPGKubernetesTransport(kube.CAFile, roots, kubePin)
	if err != nil {
		return nil, err
	}
	kubeClient := &http.Client{Transport: kubeTransport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	const mount = "/var/run/iori/controller/"
	api := ReadOwner{
		Origin: kindidentity.DatabaseEnrollmentDirectoryOrigin, PeerURI: kindidentity.DatabaseEnrollmentDirectoryServerURI,
		TLS: MTLS{
			CAFile:          mount + "backend-servers-ca.crt",
			CertificateFile: mount + "controller-plan-policy.crt",
			KeyFile:         mount + "controller-plan-policy.key",
		},
	}
	return func(ctx context.Context) (ownerhttp.Config, error) {
		if ctx == nil || ctx.Err() != nil {
			return ownerhttp.Config{}, dborderowner.ErrUnavailable
		}
		ctx, stop := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
		defer stop()
		token, err := w.effectCredential(ctx)
		if err != nil {
			return ownerhttp.Config{}, dborderowner.ErrUnavailable
		}
		record, err := readCNPGKindSealedConfigMap(ctx, kubeClient, kube.Origin, token, cnpgKindGuardPinsRecord)
		if err != nil || record.Metadata.UID != pinRecordUID {
			return ownerhttp.Config{}, dborderowner.ErrUnavailable
		}
		transport, _, err := loadV2ControllerEndpoint(api, dborderowner.DatabaseProviderProbeLifetime)
		if err != nil {
			return ownerhttp.Config{}, dborderowner.ErrUnavailable
		}
		transport.PeerSPKISHA256, err = ownerFingerprint(record.Data[kindQualificationTargetServerPin])
		if err != nil {
			return ownerhttp.Config{}, dborderowner.ErrUnavailable
		}
		return transport, nil
	}, nil
}
