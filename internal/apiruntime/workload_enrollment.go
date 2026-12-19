// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
)

type WorkloadEnrollment struct {
	ClusterID            string
	VaultAudience        string
	RegistrationClientID string
	KanameRESTOrigin     string
	KanameRESTRoots      *x509.CertPool
}

func (c *WorkloadEnrollment) open(primary access.KanameConfig) (service.WorkloadEnrollmentConfig, func() error, error) {
	if c.RegistrationClientID == "" || c.RegistrationClientID == primary.PortalClientID ||
		c.VaultAudience == primary.Audience || c.VaultAudience == primary.Issuer {
		return service.WorkloadEnrollmentConfig{}, nil, errors.New("workload enrollment requires distinct registration and Vault audiences")
	}
	admission := primary
	admission.Audience, admission.ExcludedAudience = primary.Issuer, primary.Audience
	admission.PortalClientID, admission.ServiceAccountClients = c.RegistrationClientID, nil
	admission.VaultExchange = nil
	authority, err := access.NewDirectKaname(admission)
	if err != nil {
		return service.WorkloadEnrollmentConfig{}, nil, err
	}
	verifier, err := ioriclient.NewWorkloadEnrollmentVerifier(c.KanameRESTOrigin, c.KanameRESTRoots, primary.Timeout)
	if err != nil {
		return service.WorkloadEnrollmentConfig{}, nil, errors.Join(err, authority.Close())
	}
	closeClients := func() error {
		verifier.Close()
		return authority.Close()
	}
	return service.WorkloadEnrollmentConfig{
		ClusterID: c.ClusterID, Audience: c.VaultAudience, Authenticate: authority.Authenticate,
		Verify: func(ctx context.Context, enrollment store.WorkloadEnrollment, actor access.Actor, bearer string) error {
			return authority.WithOriginalCredential(ctx, actor, sha256.Sum256([]byte(bearer)), func(context.Context) error { return nil },
				func(ctx context.Context, original []byte) error {
					err := verifier.VerifyWorkloadEnrollment(ctx, ioriclient.NativeWorkloadEnrollment{
						AccountID: enrollment.Address.AccountID, ApplicationID: enrollment.Address.ApplicationID,
						ServiceAccountID: enrollment.ServiceAccountID, ServiceAccountOperationID: enrollment.ServiceAccountOperationID,
						ClientID: enrollment.ClientID, OperationID: enrollment.KanameOperationID,
						Audience: enrollment.Audience, SubjectID: actor.SubjectID, ExpiresAt: enrollment.ExpiresAt,
					}, string(original))
					if errors.Is(err, ioriclient.ErrNativeWorkloadEnrollmentRejected) {
						return service.ErrWorkloadIssuanceRejected
					}
					return err
				})
		},
	}, closeClients, nil
}
