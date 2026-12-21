// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const databaseLoginPrefix = databaseLoginMount + "/data/orders"

type databaseMetadataIntent struct {
	Component, Target, Cluster string
	Pin                        dborderowner.OpenBaoBindingFenceRequest
}

func (m databaseMetadataIntent) enrollment() databaseidentity.OpenBaoEnrollment {
	return databaseidentity.OpenBaoEnrollment{NamespaceID: m.Pin.NamespaceID, Generation: m.Pin.Generation, MountAccessor: m.Pin.MountAccessor}
}

func (m databaseMetadataIntent) valid(s workloadFactScope, component string) bool {
	read := m.Pin.Enrollment.Enrollment.Read
	if m.Component != component || m.Cluster != s.Cluster || m.Target != s.Target || !validDatabaseMetadataScope(read.Scope) ||
		!databaseLoginScope(s, read.Scope, read.Vault) {
		return false
	}
	pin, err := kindidentity.BaoDatabaseMetadataPin(read, databaseLoginPrefix, m.enrollment(), m.Pin.ServerSPKISHA256)
	return err == nil && pin == m.Pin
}

type databaseMetadataLease func(context.Context, dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error)
type databaseMetadataIssue func(context.Context, dborderowner.OpenBaoBindingFenceRequest, databaseMetadataLease) (dborderowner.OpenBaoBindingCredential, error)

func (c *workloadObservationClient) loginMetadata(ctx context.Context, metadata databaseMetadataIntent, lease databaseMetadataLease) (dborderowner.OpenBaoBindingCredential, error) {
	var none dborderowner.OpenBaoBindingCredential
	if lease == nil {
		return none, dborderowner.ErrDenied
	}
	result, err := c.exchangeDatabaseCredential(ctx, metadata.Component, databaseLoginIntent{Metadata: &metadata},
		func(call context.Context, challenge [32]byte) (databaseLoginProof, error) {
			pin := metadata.Pin
			pin.Challenge = challenge
			signed, err := lease(call, pin)
			if err != nil || signed.Lease.Request != pin {
				return databaseLoginProof{}, dborderowner.ErrDenied
			}
			return databaseLoginProof{Challenge: challenge, IssuedAt: signed.Lease.IssuedAt.UTC(), ValidUntil: signed.Lease.ValidUntil.UTC(), Signature: signed.Signature}, nil
		})
	if err != nil {
		return none, err
	}
	return dborderowner.OpenBaoBindingCredential{Read: metadata.Pin.Enrollment.Enrollment.Read, Enrollment: metadata.enrollment(), Token: result.Token, ExpiresAt: result.ExpiresAt}, nil
}

// The native reader obtains the namespace identity before choosing its
// challenge. A changed namespace must not be sent to the lease signer.
func (c *databaseLoginController) issueMetadata(ctx context.Context, m databaseMetadataIntent,
	confirm func(context.Context, [32]byte) (databaseLoginProof, error),
) (dborderowner.OpenBaoDatabaseDataLoginResult, error) {
	var none dborderowner.OpenBaoDatabaseDataLoginResult
	readLease := func(call context.Context, q dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error) {
		var empty dborderowner.OpenBaoBindingSignedFenceLease
		want := m.Pin
		want.Challenge = q.Challenge
		if q != want || call.Err() != nil {
			return empty, dborderowner.ErrDenied
		}
		proof, err := confirm(call, q.Challenge)
		if err != nil {
			return empty, err
		}
		return dborderowner.OpenBaoBindingSignedFenceLease{Signature: proof.Signature,
			Lease: dborderowner.OpenBaoBindingFenceLease{Request: q, IssuedAt: proof.IssuedAt, ValidUntil: proof.ValidUntil}}, nil
	}
	result, err := c.metadata(ctx, m.Pin, readLease)
	if err != nil || result.Read != m.Pin.Enrollment.Enrollment.Read || result.Enrollment != m.enrollment() {
		return none, dborderowner.ErrUnavailable
	}
	return dborderowner.OpenBaoDatabaseDataLoginResult{Token: result.Token, ExpiresAt: result.ExpiresAt}, nil
}

func issueMetadataWithControllerIdentity(ctx context.Context, pin dborderowner.OpenBaoBindingFenceRequest, readLease databaseMetadataLease) (dborderowner.OpenBaoBindingCredential, error) {
	var none dborderowner.OpenBaoBindingCredential
	key, err := loadD5LeasePublicKey(infrastructureInput + "lease-public.ed25519")
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	roots, err := LoadRoots(infrastructureInput + "openbao-serving-ca.crt")
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	read := pin.Enrollment.Enrollment.Read
	credentials, err := kindidentity.NewBaoDatabaseBindingCredentials(kindidentity.BaoDatabaseDataProbeCredentialsConfig{
		Scope: read.Scope, Vault: read.Vault, VaultPathPrefix: databaseLoginPrefix, RootCAs: roots, ServerSPKISHA256: pin.ServerSPKISHA256,
		ProjectedTokenPath: infrastructureInput + "binding-probe-token"}, pin)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	defer credentials.Close()
	entries := []dborderowner.OpenBaoBindingIssuerEnrollment{pin.Enrollment.Enrollment}
	fence, err := dborderowner.NewOpenBaoBindingFence(dborderowner.OpenBaoBindingFenceConfig{
		Reader: dborderowner.OpenBaoBindingEnrollmentReaderConfig{
			Scope: read.Scope, Vault: read.Vault, VaultPathPrefix: databaseLoginPrefix, RootCAs: roots, ServerSPKISHA256: pin.ServerSPKISHA256, Timeout: vaultkv.MaxOperationTime,
			Enrollments: entries, ReadCredential: credentials.ReadCredential,
		}, EnvironmentScoped: true, Generation: pin.Generation, MountAccessor: pin.MountAccessor, LeasePublicKey: key,
		Enrollments: []dborderowner.OpenBaoBindingFenceEnrollment{pin.Enrollment}, ReadLease: readLease,
	})
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	issue, err := dborderowner.NewOpenBaoBindingIssuer(dborderowner.OpenBaoBindingIssuerConfig{
		Scope: read.Scope, Vault: read.Vault, VaultPathPrefix: databaseLoginPrefix, EnvironmentScoped: true, RootCAs: roots, ServerSPKISHA256: pin.ServerSPKISHA256,
		Timeout: vaultkv.MaxOperationTime, TokenTTL: pin.Enrollment.TokenExplicitMaxTTL, Enrollments: entries, Credential: credentials.Credential,
		VerifyReadEnrollment: fence.VerifyReadEnrollment,
	})
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	return issue(ctx, read)
}
