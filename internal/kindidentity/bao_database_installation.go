// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"os"
	"time"
)

const (
	databasePolicyIssuerTokenPath = "/var/run/iori/bao-database-auth/policy-token"
	databaseRoleIssuerTokenPath   = "/var/run/iori/bao-database-auth/role-token"
)

type databasePlatformCredentials struct {
	policyIssuer, roleIssuer, pkiReader string
	expiresAt                           time.Time
}

func openDatabasePlatformTokens() (*BaoDatabaseEnrollmentTokenSource, error) {
	ca, err := readProjected(caPath)
	if err != nil {
		return nil, errDatabaseKubernetesToken
	}
	return NewBaoDatabaseEnrollmentTokenSource(BaoDatabaseEnrollmentTokenSourceConfig{
		KubernetesCA: ca, KubernetesTokenPath: tokenPath, PolicyIssuerTokenPath: databasePolicyIssuerTokenPath,
		RoleIssuerTokenPath: databaseRoleIssuerTokenPath, PodName: os.Getenv("IORI_CONTROLLER_POD_NAME"), PodUID: os.Getenv("IORI_CONTROLLER_POD_UID"),
	})
}

// The OpenBao release precedes Iori. Audit the fixed authorities without
// relying on an Iori Pod, a tenant order, or a Kubernetes write.
func verifyDatabasePlatformInstallation(ctx context.Context, anchors map[string]string) error {
	tokens, err := openDatabasePlatformTokens()
	if err != nil {
		return err
	}
	defer tokens.Close()
	credentials, err := tokens.databasePlatformCredentials(ctx, DatabaseDataPKIReaderTokenPath, DatabaseDataPKIWriterTokenPath)
	if err != nil {
		return err
	}
	client, err := newConsumerServingCAClient([]byte(anchors[consumerCAServingAnchor]))
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	b := baoClient{origin: platformLoginOrigin, http: client}
	if _, err := b.verifyDatabasePlatformReader(ctx, anchors, credentials.pkiReader, credentials.expiresAt); err != nil {
		return err
	}
	return b.verifyDatabasePlatformEnrollment(ctx, credentials)
}

// Verify every projection against the controller Pod and the same
// ServiceAccount UID before using any credential for the platform audit.
func (s *BaoDatabaseEnrollmentTokenSource) databasePlatformCredentials(ctx context.Context,
	readerPath, writerPath string,
) (databasePlatformCredentials, error) {
	var credentials databasePlatformCredentials
	_, base, err := s.readToken(ctx, s.apiTokenPath, s.apiAudience)
	if err != nil {
		return credentials, err
	}
	credentials.expiresAt = time.Unix(base.expiresAt, 0)
	for _, projection := range [...]struct {
		role, path string
		credential *string
	}{
		{DatabaseEnrollmentPolicyIssuerRole, s.policyTokenPath, &credentials.policyIssuer},
		{DatabaseEnrollmentRoleIssuerRole, s.roleTokenPath, &credentials.roleIssuer},
		{DatabaseDataPKIWriterRole, writerPath, nil},
		{DatabaseDataPKIReaderRole, readerPath, &credentials.pkiReader},
	} {
		token, claims, err := s.readToken(ctx, projection.path, (FoundationRole{Name: projection.role}).Audience())
		if err != nil || claims.accountUID != base.accountUID || claims.expiresAt-claims.issuedAt > databaseKubernetesTokenLifetime {
			return databasePlatformCredentials{}, errDatabaseKubernetesToken
		}
		credentials.expiresAt = earlierDatabaseEnrollmentDeadline(credentials.expiresAt, time.Unix(claims.expiresAt, 0))
		if projection.credential != nil {
			*projection.credential = token
		}
	}
	if err := checkDatabaseEnrollmentDeadline(ctx, credentials.expiresAt); err != nil {
		return databasePlatformCredentials{}, err
	}
	return credentials, nil
}

// Both issuers can read the exact policies and roles that enable delegation
// within the installation's database namespace.
func (b baoClient) verifyDatabasePlatformEnrollment(ctx context.Context, credentials databasePlatformCredentials) error {
	issuers, err := planDatabaseEnrollmentIssuers()
	if err != nil {
		return err
	}
	policyToken, policyExpiry, err := b.loginDatabaseEnrollmentRole(ctx, issuers.policy, credentials.policyIssuer, credentials.expiresAt)
	if err != nil {
		return err
	}
	until := earlierDatabaseEnrollmentDeadline(credentials.expiresAt, policyExpiry)
	roleToken, roleExpiry, err := b.loginDatabaseEnrollmentRole(ctx, issuers.binding, credentials.roleIssuer, until)
	if err != nil {
		return err
	}
	until = earlierDatabaseEnrollmentDeadline(until, roleExpiry)
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	for _, token := range [...]string{policyToken, roleToken} {
		if err := b.checkDatabaseEnrollmentIssuers(ctx, token, issuers); err != nil {
			return err
		}
	}
	return checkDatabaseEnrollmentDeadline(ctx, until)
}

func (b baoClient) verifyDatabasePlatformReader(ctx context.Context, anchors map[string]string, credential string, until time.Time,
) (databaseDataPKIRootAuthorization, error) {
	var none databaseDataPKIRootAuthorization
	login, cancel := context.WithDeadline(ctx, until)
	reader, expiry, err := b.loginDatabasePKIRole(login, DatabaseDataPKIReaderRole, credential)
	cancel()
	if err != nil {
		return none, err
	}
	ctx, stop := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(expiry, until))
	defer stop()
	plan, err := b.readDatabaseDataPKIAuthority(ctx, reader, anchors)
	if err != nil {
		return none, err
	}
	if err := b.verifyDatabaseDataPKIRootAuthorization(ctx, reader, plan); err != nil {
		return none, err
	}
	if checkDatabaseEnrollmentDeadline(ctx, earlierDatabaseEnrollmentDeadline(expiry, until)) != nil {
		return none, errDatabaseDataPKI
	}
	return plan, nil
}
