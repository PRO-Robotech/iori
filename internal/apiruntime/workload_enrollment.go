// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type WorkloadEnrollment struct {
	ClusterID            string
	VaultAudience        string
	RegistrationClientID string
	KanameRESTOrigin     string
	KanameRESTRoots      *x509.CertPool
	KanameRESTReadTLS    func() (ioriclient.WorkloadEnrollmentTLS, error)
}

func (c *WorkloadEnrollment) openVerifier(timeout time.Duration) (*ioriclient.WorkloadEnrollmentVerifier, error) {
	if read := c.KanameRESTReadTLS; read != nil {
		config, err := read()
		if err != nil {
			return nil, err
		}
		return ioriclient.NewWorkloadEnrollmentVerifierWithTLS(c.KanameRESTOrigin, config, timeout)
	}
	return ioriclient.NewWorkloadEnrollmentVerifier(c.KanameRESTOrigin, c.KanameRESTRoots, timeout)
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
	verifier, err := c.openVerifier(primary.Timeout)
	if err != nil {
		return service.WorkloadEnrollmentConfig{}, nil, errors.Join(err, authority.Close())
	}
	currentVerifier := func() (*ioriclient.WorkloadEnrollmentVerifier, func(), error) {
		return verifier, func() {}, nil
	}
	if c.KanameRESTReadTLS != nil {
		verifier.Close()
		currentVerifier = func() (*ioriclient.WorkloadEnrollmentVerifier, func(), error) {
			current, err := c.openVerifier(primary.Timeout)
			if err != nil {
				return nil, nil, err
			}
			return current, current.Close, nil
		}
	}
	closeClients := func() error {
		verifier.Close()
		return authority.Close()
	}
	return service.WorkloadEnrollmentConfig{
		ClusterID: c.ClusterID, Audience: c.VaultAudience, Authenticate: authority.Authenticate,
		Observe: func(ctx context.Context, reservation store.Receipt, actor access.Actor, bearer string, query service.WorkloadObservationQuery) (*ioriv1.RegistrationWorkloadObservation, error) {
			expected := ioriclient.NativeWorkloadEnrollmentObservation{
				AccountID: reservation.Address.AccountID, ApplicationID: reservation.Address.ApplicationID, SubjectID: actor.SubjectID,
				ReservationOperationID: reservation.ID, ReservationCreatedAt: reservation.CommittedAt,
			}
			var observation ioriv1.RegistrationWorkloadObservation
			err := authority.WithOriginalCredential(ctx, actor, sha256.Sum256([]byte(bearer)), func(context.Context) error { return nil },
				func(ctx context.Context, original []byte) error {
					verifier, closeVerifier, err := currentVerifier()
					if err != nil {
						return err
					}
					defer closeVerifier()
					if !query.Issuance {
						var account ioriclient.WorkloadServiceAccountTicket
						var err error
						if query.ServiceAccountID != "" {
							ticket := ioriclient.WorkloadServiceAccountTicket{OperationID: query.ServiceAccountOperationID, ServiceAccountID: query.ServiceAccountID}
							account, err = verifier.ObserveKnownWorkloadEnrollment(ctx, expected, ticket, string(original))
						} else {
							account, err = verifier.ObserveWorkloadEnrollment(ctx, expected, string(original))
						}
						if err != nil {
							return err
						}
						observation.ServiceAccountId, observation.ServiceAccountOperationId = account.ServiceAccountID, account.OperationID
						return nil
					}
					issued, err := verifier.ObserveWorkloadFederationIssuance(ctx, expected, c.VaultAudience, string(original))
					if err != nil {
						return err
					}
					observation.ServiceAccountId, observation.ServiceAccountOperationId = issued.ServiceAccountID, issued.ServiceAccountOperationID
					observation.ClientId, observation.KanameOperationId = &issued.ClientID, &issued.OperationID
					return nil
				})
			if errors.Is(err, ioriclient.ErrNativeWorkloadEnrollmentRejected) {
				return nil, service.ErrWorkloadIssuanceRejected
			}
			if err != nil {
				return nil, err
			}
			return &observation, nil
		},
		Verify: func(ctx context.Context, enrollment store.WorkloadEnrollment, actor access.Actor, bearer string) error {
			return authority.WithOriginalCredential(ctx, actor, sha256.Sum256([]byte(bearer)), func(context.Context) error { return nil },
				func(ctx context.Context, original []byte) error {
					verifier, closeVerifier, err := currentVerifier()
					if err != nil {
						return err
					}
					defer closeVerifier()
					err = verifier.VerifyWorkloadEnrollment(ctx, ioriclient.NativeWorkloadEnrollment{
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
