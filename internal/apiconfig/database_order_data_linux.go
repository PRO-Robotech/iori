//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"
	"slices"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// OpenDatabaseDataProfile selects the installed issuer by authenticated
// Environment. It supplies native enrollment and lease readers, never a
// user-selected address, TLS authority or IAM decision. Opening the profile
// must not issue a token or load the data certificate.
type OpenDatabaseDataProfile func(context.Context, dborderowner.Scope) (dborderowner.OpenBaoDatabaseDataIssuerConfig, func(), error)

type databaseDataBroker struct {
	installation string
	directory    databaseMetadataDirectory
	observe      func(context.Context, referencemeta.DatabaseWorkloadQuery) ([]referencemeta.DatabaseWorkloadBinding, time.Time, error)
	open         OpenDatabaseDataProfile
	roots        *x509.CertPool
	timeout      time.Duration
}

func (b databaseDataBroker) issue(ctx context.Context, request dborderowner.OpenBaoDatabaseDataAccess) (dborderowner.OpenBaoDatabaseDataCredential, error) {
	var none dborderowner.OpenBaoDatabaseDataCredential
	if ctx == nil || ctx.Err() != nil || b.open == nil || b.observe == nil || b.directory.read == nil ||
		!request.Scope.Valid() || request.Scope.InstallationID != b.installation || request.Scope.ClusterID != b.directory.cluster || request.Scope.ComponentID != b.directory.component ||
		!time.Now().Before(request.EvidenceExpiresAt) {
		return none, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, request.EvidenceExpiresAt)
	defer cancel()
	scope := databaseMetadataWorkloadScope(request.Scope)
	physical, err := b.directory.physicalVault(scope)
	if err != nil || physical != request.Vault {
		return none, dborderowner.ErrUnavailable
	}
	cfg, closeProfile, err := b.open(ctx, scope)
	if closeProfile != nil {
		defer closeProfile()
	}
	if err != nil || ctx.Err() != nil || cfg.Scope != scope || cfg.Vault != physical ||
		cfg.PrimaryVaultNamespace != b.directory.primary.Namespace || cfg.Authorize != nil {
		return none, dborderowner.ErrUnavailable
	}
	cfg.RootCAs, cfg.Timeout, cfg.Authorize = b.roots, b.timeout, b.authorize
	issue, err := dborderowner.NewOpenBaoDatabaseDataIssuer(cfg)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	return issue(ctx, request)
}

// authorize asks the authenticated metadata owner for a fresh decision over
// the entire current declaration. An individual KV selector cannot remove a
// sibling binding from the Kaname checks. No result survives this attempt.
func (b databaseDataBroker) authorize(ctx context.Context, access dborderowner.OpenBaoDatabaseDataAccess) (dborderowner.OpenBaoDatabaseDataAuthorization, error) {
	var none dborderowner.OpenBaoDatabaseDataAuthorization
	started := time.Now().UTC()
	s := access.Scope
	if ctx == nil || ctx.Err() != nil || !s.Valid() || s.InstallationID != b.installation || s.ClusterID != b.directory.cluster || s.ComponentID != b.directory.component ||
		!started.Before(access.EvidenceExpiresAt) || b.observe == nil || b.directory.read == nil {
		return none, dborderowner.ErrUnavailable
	}
	target, err := b.directory.read(ctx, databaseMetadataWorkloadScope(s))
	if err != nil || ctx.Err() != nil || target == nil {
		return none, dborderowner.ErrUnavailable
	}
	principal := target.GetLiveWorkloadIdentity()
	expiry := principal.GetExpiresAt()
	if expiry.CheckValid() != nil || !time.Now().Before(expiry.AsTime()) || principal.GetClusterId() != s.ClusterID ||
		principal.GetServiceAccountId() != access.ServiceAccountID || principal.GetClientId() != access.ClientID ||
		strconv.FormatInt(target.GetTarget().GetGeneration(), 10) != s.AssignmentGeneration ||
		strconv.FormatInt(target.GetCurrent().GetRevision(), 10) != s.Revision {
		return none, dborderowner.ErrUnavailable
	}
	selectors, err := deploymentrender.NativeDatabaseSelectors(target, s.ComponentID)
	index := slices.Index(selectors, access.Selector)
	if err != nil || index < 0 {
		return none, dborderowner.ErrUnavailable
	}
	until := started.Add(vaultkv.MaxOperationTime)
	for _, deadline := range []time.Time{access.EvidenceExpiresAt, expiry.AsTime()} {
		if deadline.Before(until) {
			until = deadline
		}
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	facts, valid, err := b.observe(ctx, referencemeta.DatabaseWorkloadQuery{
		Scope: s, ServiceAccountID: access.ServiceAccountID, ClientID: access.ClientID, Selectors: slices.Clone(selectors),
	})
	if err != nil || ctx.Err() != nil || len(facts) != len(selectors) {
		return none, dborderowner.ErrUnavailable
	}
	if valid.Before(until) {
		until = valid
	}
	for i, fact := range facts {
		if fact.Selector != selectors[i] || !fact.ValidForScope(b.directory.primary, []string{b.directory.mount}, s) {
			return none, dborderowner.ErrUnavailable
		}
	}
	fact := facts[index]
	digest, err := fact.BindingDigest()
	if err != nil || digest != access.BindingDigest || fact.Vault != access.Vault ||
		fact.Enrollment != access.Enrollment || fact.Reference.Path != access.Path || fact.Reference.Version != access.Version ||
		ctx.Err() != nil || !time.Now().Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	return dborderowner.OpenBaoDatabaseDataAuthorization{Access: access, MeasuredAt: started, ExpiresAt: until}, nil
}
