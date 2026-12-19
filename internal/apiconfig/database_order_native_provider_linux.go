//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/url"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
)

type databaseMetadataProvider struct {
	installation, component, target, cluster, origin, mount, prefix string
	read                                                            databaseProviderProfileRead
	probe                                                           dborderowner.DatabaseProviderProbe
	issue                                                           func(context.Context, DatabaseProviderSelection, databaseProviderProfile, dborderowner.OpenBaoBindingRead) (dborderowner.OpenBaoBindingCredential, error)
}

// Read the public writer profile over a separate mTLS connection. In
// particular, readiness for an unassigned Environment needs no writer keys
// and must not try to resolve a published order or an existing assignment.
func (c databaseWorkloadConfiguration) openProvider(guard vaultWorkloadRouteConfiguration) (OpenDatabaseProviderSession, dborderowner.DatabaseProviderProbe, error) {
	budget := guard.Timeout.Value()
	transport, err := c.providerTransport(budget)
	if err != nil {
		return nil, nil, err
	}
	read, err := newDatabaseProviderProfileClient(c.InstallationID, transport)
	if err != nil {
		return nil, nil, err
	}
	lease, key, err := c.bindingLease(budget)
	if err != nil {
		return nil, nil, err
	}
	probe := func(ctx context.Context, scope dborderowner.Scope, class string) (time.Time, error) {
		if ctx == nil || ctx.Err() != nil || !validDatabaseMetadataScope(scope) || scope.InstallationID != c.InstallationID || class != spec.DatabaseClassPostgresSmall {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		client, err := NewDatabaseProviderProbeClient(scope, transport)
		if err != nil {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		return client(ctx, scope, class)
	}
	native := databaseMetadataProvider{
		installation: c.InstallationID, component: c.ComponentID, target: guard.NativeObservation.TargetID,
		cluster: guard.Proof.ClusterID, origin: guard.Vault.Origin, mount: guard.NativeObservation.DatabaseMounts[0],
		prefix: c.Data.VaultPathPrefix, read: read, probe: probe,
		issue: func(ctx context.Context, s DatabaseProviderSelection, p databaseProviderProfile, r dborderowner.OpenBaoBindingRead) (dborderowner.OpenBaoBindingCredential, error) {
			return c.issueMetadata(ctx, guard, lease, key, s, p, r)
		},
	}
	return native.open, probe, nil
}

func (c databaseWorkloadConfiguration) providerTransport(budget time.Duration) (ownerhttp.Config, error) {
	var none ownerhttp.Config
	transport, err := loadWorkloadOwnerTransport(c.Provider, budget)
	if err != nil {
		return none, err
	}
	if c.ServingPinsDirectory != "" {
		enrollment, err := loadDatabaseServerEnrollment(c.ServingPinsDirectory, "iori-controller-database-provider-server", transport.Origin, transport.PeerURI)
		if err != nil || c.ProviderCertificateFile != "" || !transport.RootCAs.Equal(enrollment.roots) ||
			enrollment.pin == sha256.Sum256(transport.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) ||
			c.Data.leaseEnrollment == nil || enrollment.pin == c.Data.leaseEnrollment.pin {
			return none, errors.New("database provider requires its own enrolled server key and issuer")
		}
		transport.RootCAs, transport.MinTLSVersion, transport.CancelDialWithRequest = enrollment.roots, tls.VersionTLS13, true
		return transport, nil
	}
	leaf, pin, err := databaseWorkloadLeaf(c.ProviderCertificateFile, transport.PeerURI, x509.ExtKeyUsageServerAuth)
	origin, parseErr := url.Parse(transport.Origin)
	if err != nil || parseErr != nil || origin.Hostname() == "" || pin == sha256.Sum256(transport.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) {
		return none, errors.New("database provider requires a separate pinned writer identity")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: transport.RootCAs, DNSName: origin.Hostname(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return none, errors.New("database provider certificate does not match the installed writer")
	}
	roots := x509.NewCertPool()
	roots.AddCertWithConstraint(leaf, func(chain []*x509.Certificate) error {
		if len(chain) != 1 || !chain[0].Equal(leaf) {
			return ownerhttp.ErrUnavailable
		}
		return nil
	})
	transport.RootCAs, transport.MinTLSVersion, transport.CancelDialWithRequest = roots, tls.VersionTLS13, true
	return transport, nil
}

func (c databaseWorkloadConfiguration) bindingLease(budget time.Duration) (databaseReferenceLeaseClient, ed25519.PublicKey, error) {
	var none databaseReferenceLeaseClient
	data := c.Data.Lease
	signer := databaseReferenceLeaseSigner{Origin: data.Origin, PeerURI: data.PeerURI, PeerSPKISHA256: data.PeerSPKISHA256,
		ServingCertificateFile: data.ServingCertificateFile, ClientCertificateFile: c.BindingClientCertificateFile, ClientKeyFile: c.BindingClientKeyFile}
	lease, pair, pin, err := signer.openWithTrust(budget, c.Data.leaseEnrollment)
	if err != nil {
		return none, nil, err
	}
	public, err := loadD5LeasePublicKey(data.LeasePublicKeyFile)
	if err != nil {
		return none, nil, err
	}
	broker, err := loadKeyPair(data.ClientCertificateFile, data.ClientKeyFile)
	if err != nil {
		return none, nil, err
	}
	if err := databaseReferenceSeparateIdentities([]string{data.PeerURI}, pin, public,
		[]vaultRouteIdentity{{pair, x509.ExtKeyUsageClientAuth}, {&broker, x509.ExtKeyUsageClientAuth}}, nil); err != nil {
		return none, nil, errors.New("database lease owner requires separate broker and metadata clients")
	}
	return lease, public, nil
}

func (d databaseMetadataProvider) open(ctx context.Context, s DatabaseProviderSelection) (DatabaseProviderSession, error) {
	var none DatabaseProviderSession
	if ctx == nil || ctx.Err() != nil || d.probe == nil || d.read == nil || d.issue == nil ||
		!validDatabaseProviderProfileSelection(d.installation, s) || s.ComponentID != d.component || s.TargetID != d.target ||
		s.ClusterID != d.cluster || s.Vault.Origin != d.origin || s.Vault.KVMount != d.mount {
		return none, dborderowner.ErrUnavailable
	}
	profile, err := d.read(ctx, s)
	if err != nil {
		return none, err
	}
	if !databaseProviderCurrent(ctx, profile.ValidUntil) || !profile.Enrollment.Valid() || profile.ProviderNamespaceUID == "" {
		return none, dborderowner.ErrUnavailable
	}
	confirm := func(ctx context.Context, asked DatabaseProviderSelection, pin databaseidentity.OpenBaoEnrollment) error {
		if asked != s || pin != profile.Enrollment || !databaseProviderCurrent(ctx, profile.ValidUntil) {
			return dborderowner.ErrUnavailable
		}
		now, err := d.read(ctx, s)
		if err != nil || now.ProviderNamespaceUID != profile.ProviderNamespaceUID || now.Enrollment != pin ||
			!databaseProviderCurrent(ctx, now.ValidUntil) || !databaseProviderCurrent(ctx, profile.ValidUntil) {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	issue := func(ctx context.Context, r dborderowner.OpenBaoBindingRead) (dborderowner.OpenBaoBindingCredential, error) {
		if r.Scope != s.Scope || r.Vault != s.Vault || r.Version != "1" || !databaseProviderCurrent(ctx, profile.ValidUntil) {
			return dborderowner.OpenBaoBindingCredential{}, dborderowner.ErrUnavailable
		}
		return d.issue(ctx, s, profile, r)
	}
	return DatabaseProviderSession{Selection: s, ProviderNamespaceUID: profile.ProviderNamespaceUID, Enrollment: profile.Enrollment,
		VaultPathPrefix: d.prefix, ValidUntil: profile.ValidUntil, Probe: d.probe, Issue: issue, Confirm: confirm}, nil
}

// Issuance is deliberately lazy. Opening a session, probing an offer or
// looking up a missing publication must never acquire a subkeys credential.
func (c databaseWorkloadConfiguration) issueMetadata(ctx context.Context, guard vaultWorkloadRouteConfiguration,
	lease databaseReferenceLeaseClient, key ed25519.PublicKey, s DatabaseProviderSelection, p databaseProviderProfile,
	read dborderowner.OpenBaoBindingRead) (dborderowner.OpenBaoBindingCredential, error) {
	var none dborderowner.OpenBaoBindingCredential
	if !databaseProviderCurrent(ctx, p.ValidUntil) || read.Scope != s.Scope || read.Vault != s.Vault || read.Version != "1" {
		return none, dborderowner.ErrUnavailable
	}
	budget := guard.Timeout.Value()
	trust, err := c.Data.trust(ctx, guard.Vault, budget)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	prefix := c.Data.VaultPathPrefix
	pin, err := kindidentity.BaoDatabaseMetadataPin(read, prefix, p.Enrollment, trust.serverPin)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	credentials, err := kindidentity.NewBaoDatabaseBindingCredentials(kindidentity.BaoDatabaseDataProbeCredentialsConfig{
		Scope: s.Scope, Vault: s.Vault, VaultPathPrefix: prefix, RootCAs: trust.roots, ServerSPKISHA256: trust.serverPin,
		ProjectedTokenPath: c.BindingProbeTokenFile}, pin)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	defer credentials.Close()
	entries := []dborderowner.OpenBaoBindingIssuerEnrollment{pin.Enrollment.Enrollment}
	fence, err := dborderowner.NewOpenBaoBindingFence(dborderowner.OpenBaoBindingFenceConfig{
		Reader: dborderowner.OpenBaoBindingEnrollmentReaderConfig{
			Scope: s.Scope, Vault: s.Vault, VaultPathPrefix: prefix, RootCAs: trust.roots, ServerSPKISHA256: trust.serverPin, Timeout: budget,
			Enrollments: entries, ReadCredential: credentials.ReadCredential,
		}, EnvironmentScoped: true, Generation: pin.Generation, MountAccessor: pin.MountAccessor, LeasePublicKey: key,
		Enrollments: []dborderowner.OpenBaoBindingFenceEnrollment{pin.Enrollment}, ReadLease: lease.read,
	})
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	issue, err := dborderowner.NewOpenBaoBindingIssuer(dborderowner.OpenBaoBindingIssuerConfig{
		Scope: s.Scope, Vault: s.Vault, VaultPathPrefix: prefix, EnvironmentScoped: true, RootCAs: trust.roots, ServerSPKISHA256: trust.serverPin,
		Timeout: budget, TokenTTL: pin.Enrollment.TokenExplicitMaxTTL, Enrollments: entries, Credential: credentials.Credential,
		VerifyReadEnrollment: fence.VerifyReadEnrollment,
	})
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	return issue(ctx, read)
}
