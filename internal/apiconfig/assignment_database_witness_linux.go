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
)

func (w *loadedAssignmentInstallationWorkload) openDatabaseEnrollmentWitnessReader(installation string, kubePin [sha256.Size]byte,
	pinRecordUID string,
) (kindidentity.DatabaseEnrollmentWitnessReadback, error) {
	if w.effectCredential == nil || !jwsv1.ValidJTI(pinRecordUID) {
		return nil, errors.New("database enrollment witness needs the installed controller and API certificate pin record")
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
	return func(ctx context.Context, scope dborderowner.Scope, generation string) (kindidentity.BaoDatabaseFoundationAuditWitness, error) {
		var none kindidentity.BaoDatabaseFoundationAuditWitness
		if ctx == nil || scope.InstallationID != installation || ctx.Err() != nil {
			return none, dborderowner.ErrUnavailable
		}
		ctx, stop := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
		defer stop()
		token, err := w.effectCredential(ctx)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		record, err := readCNPGKindSealedConfigMap(ctx, kubeClient, kube.Origin, token, cnpgKindGuardPinsRecord)
		if err != nil || record.Metadata.UID != pinRecordUID {
			return none, dborderowner.ErrUnavailable
		}
		transport, _, err := loadControllerEndpoint(api, dborderowner.DatabaseProviderProbeLifetime)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		transport.PeerSPKISHA256, err = ownerFingerprint(record.Data[kindQualificationTargetServerPin])
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		read, err := kindidentity.NewDatabaseEnrollmentWitnessClient(installation, transport)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		return read(ctx, scope, generation)
	}, nil
}
