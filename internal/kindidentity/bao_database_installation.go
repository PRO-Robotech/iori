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
	client, err := newConsumerServingCAClient([]byte(anchors[consumerCAServingAnchor]))
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	b := baoClient{origin: platformLoginOrigin, http: client}
	_, err = b.databasePlatformAuthority(ctx, tokens, anchors, DatabaseDataPKIReaderTokenPath, DatabaseDataPKIWriterTokenPath)
	return err
}

// Verify every projection against the controller Pod and the same
// ServiceAccount UID. Only the read credential is used to log in.
func (s *BaoDatabaseEnrollmentTokenSource) databasePlatformReader(ctx context.Context,
	readerPath, writerPath string,
) (string, time.Time, error) {
	_, base, err := s.readToken(ctx, s.apiTokenPath, s.apiAudience)
	if err != nil {
		return "", time.Time{}, err
	}
	var reader string
	until := time.Unix(base.expiresAt, 0)
	for _, projection := range [...]struct{ role, path string }{
		{DatabaseEnrollmentPolicyIssuerRole, s.policyTokenPath},
		{DatabaseEnrollmentRoleIssuerRole, s.roleTokenPath},
		{DatabaseDataPKIWriterRole, writerPath},
		{DatabaseDataPKIReaderRole, readerPath},
	} {
		token, claims, err := s.readToken(ctx, projection.path, (FoundationRole{Name: projection.role}).Audience())
		if err != nil || claims.accountUID != base.accountUID || claims.expiresAt-claims.issuedAt > databaseKubernetesTokenLifetime {
			return "", time.Time{}, errDatabaseKubernetesToken
		}
		until = earlierDatabaseEnrollmentDeadline(until, time.Unix(claims.expiresAt, 0))
		if projection.role == DatabaseDataPKIReaderRole {
			reader = token
		}
	}
	if err := checkDatabaseEnrollmentDeadline(ctx, until); err != nil {
		return "", time.Time{}, err
	}
	return reader, until, nil
}

func (b baoClient) databasePlatformAuthority(ctx context.Context, s *BaoDatabaseEnrollmentTokenSource,
	anchors map[string]string, readerPath, writerPath string,
) (databaseDataPKIRootAuthorization, error) {
	credential, until, err := s.databasePlatformReader(ctx, readerPath, writerPath)
	if err != nil {
		return databaseDataPKIRootAuthorization{}, err
	}
	return b.verifyDatabasePlatformReader(ctx, anchors, credential, until)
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
