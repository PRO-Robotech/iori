// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// DatabaseMetadataScopeResolver resolves the asserted Environment against a
// current trusted enrollment and returns only its scoped read-side profile.
// ErrNotFound means the authority confirmed the exact enrollment is absent.
// The caller owns Close even when the resolver returns an error.
type DatabaseMetadataScopeResolver func(context.Context, dborderowner.Scope) (DatabaseMetadataScope, error)

type DatabaseMetadataScope struct {
	Registry dborderowner.Config
	// The issuer pins both the logical primary and the child enrollment.
	// Confirm is called after the last read and before returning any result.
	Options    dborderowner.MetadataOptions
	ValidUntil time.Time
	Confirm    func(context.Context) error
	// Database must use hostname-verified TLS with installed trust and a
	// login enrolled in the exact Environment's read-only metadata role.
	Database *pgxpool.Config
	// Probe reads live scoped provider readiness, including the binding path.
	Probe dborderowner.DatabaseProviderProbe
	// Issue obtains a credential for the exact KV metadata read once the
	// registry has confirmed a publication. It is never called for an offer.
	Issue dborderowner.IssueOpenBaoBindingCredential
	// Close releases resolver-owned resources after all scoped reads finish.
	Close func()
}

type databaseMetadataAuthorities struct {
	declaration referencemeta.DatabaseDeclarationAuthority
	workload    referencemeta.DatabaseWorkloadAuthority
	offers      referencemeta.DatabaseOfferAuthority
	close       func()
	until       time.Time
	confirm     func(context.Context) error
}

// Each dispatch gets a fresh scoped database session and provider profile.
// The limit applies before resolution and until cleanup completes. A full
// listener returns an unavailable result without queuing further lookups.
const databaseMetadataConcurrentScopes = 16

type databaseMetadataDispatch struct {
	installation      string
	environmentScoped bool
	primaryMount      string
	vault             vaultkv.Endpoint
	slots             chan struct{}
	preflight         referencemeta.DatabaseOfferAuthority
	resolve           DatabaseMetadataScopeResolver
	open              func(context.Context, DatabaseMetadataScope) (databaseMetadataAuthorities, error)
}

func (d *databaseMetadataDispatch) acquire(ctx context.Context, scope dborderowner.Scope) (_ context.Context, _ databaseMetadataAuthorities, err error) {
	if ctx == nil || ctx.Err() != nil || scope.InstallationID != d.installation || !validDatabaseMetadataScope(scope) {
		return nil, databaseMetadataAuthorities{}, dborderowner.ErrUnavailable
	}
	select {
	case d.slots <- struct{}{}:
	default:
		return nil, databaseMetadataAuthorities{}, dborderowner.ErrUnavailable
	}
	var resolved DatabaseMetadataScope
	var authorities databaseMetadataAuthorities
	release := func() {
		defer func() { <-d.slots }()
		if resolved.Close != nil {
			defer resolved.Close()
		}
		if authorities.close != nil {
			authorities.close()
		}
	}
	defer func() {
		if err != nil {
			release()
		}
	}()

	resolved, err = d.resolve(ctx, scope)
	switch {
	case ctx.Err() != nil:
		return nil, databaseMetadataAuthorities{}, dborderowner.ErrUnavailable
	case errors.Is(err, dborderowner.ErrNotFound):
		return nil, databaseMetadataAuthorities{}, dborderowner.ErrNotFound
	case err != nil, !d.matches(scope, resolved):
		return nil, databaseMetadataAuthorities{}, dborderowner.ErrUnavailable
	}
	if d.environmentScoped {
		bounded, cancel := context.WithDeadline(ctx, resolved.ValidUntil)
		ctx = bounded
		cleanup := release
		release = func() {
			cancel()
			cleanup()
		}
	}
	authorities, err = d.open(ctx, resolved)
	if err != nil || ctx.Err() != nil {
		return nil, databaseMetadataAuthorities{}, dborderowner.ErrUnavailable
	}
	return ctx, databaseMetadataAuthorities{declaration: authorities.declaration, workload: authorities.workload,
		offers: authorities.offers, close: release, until: resolved.ValidUntil, confirm: resolved.Confirm}, nil
}

func (d *databaseMetadataDispatch) matches(scope dborderowner.Scope, resolved DatabaseMetadataScope) bool {
	if resolved.Registry.Scope != scope || resolved.Registry.EnvironmentScoped != d.environmentScoped {
		return false
	}
	if !d.environmentScoped {
		return resolved.Registry.Vault == d.vault && resolved.Options == (dborderowner.MetadataOptions{}) &&
			resolved.ValidUntil.IsZero() && resolved.Confirm == nil
	}
	a := scope.Address
	physical := d.vault
	physical.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	primary := d.vault
	primary.KVMount = d.primaryMount
	return d.vault.Namespace == "" && physical.Namespace != "" && resolved.Registry.Vault == physical &&
		primary.Validate() == nil && d.primaryMount != d.vault.KVMount &&
		resolved.Options == (dborderowner.MetadataOptions{EnvironmentScoped: true, PrimaryVault: primary}) &&
		resolved.Confirm != nil && time.Now().Before(resolved.ValidUntil)
}

func (a databaseMetadataAuthorities) confirmed(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	if a.confirm == nil {
		return a.until.IsZero()
	}
	if !time.Now().Before(a.until) {
		return false
	}
	return a.confirm(ctx) == nil && ctx.Err() == nil && time.Now().Before(a.until)
}

func (a databaseMetadataAuthorities) expiry(expiry time.Time) time.Time {
	if !a.until.IsZero() && a.until.Before(expiry) {
		return a.until
	}
	return expiry
}

func validDatabaseMetadataScope(s dborderowner.Scope) bool {
	a := s.Address
	return jwsv1.ValidID(s.InstallationID) && jwsv1.ValidID(a.AccountID) && jwsv1.ValidID(a.ProjectID) &&
		jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID)
}

func (d *databaseMetadataDispatch) CheckDatabaseOffer(ctx context.Context, q referencemeta.DatabaseOfferCheck) (referencemeta.DatabaseOfferObservation, error) {
	var denied referencemeta.DatabaseOfferObservation
	if ctx == nil {
		return denied, dborderowner.ErrUnavailable
	}
	if q.Peer.Role != referencemeta.DatabaseDeclarationRole || (q.Actor.AccountID != "" && q.Actor.AccountID != q.Address.AccountID) {
		return denied, nil
	}
	if !time.Now().Before(q.Actor.ExpiresAt) {
		return denied, access.ErrUnauthenticated
	}
	ctx, cancel := context.WithDeadline(ctx, q.Actor.ExpiresAt)
	defer cancel()
	if d.environmentScoped {
		if d.preflight == nil || q.InstallationID != d.installation || ctx.Err() != nil {
			return denied, dborderowner.ErrUnavailable
		}
		select {
		case d.slots <- struct{}{}:
			defer func() { <-d.slots }()
		default:
			return denied, dborderowner.ErrUnavailable
		}
		return d.preflight.CheckDatabaseOffer(ctx, q)
	}
	ctx, a, err := d.acquire(ctx, dborderowner.Scope{InstallationID: q.InstallationID, Address: q.Address})
	switch {
	case errors.Is(err, dborderowner.ErrNotFound):
		return denied, nil
	case err != nil:
		return denied, err
	}
	defer a.close()
	offer, err := a.offers.CheckDatabaseOffer(ctx, q)
	if err != nil {
		return denied, err
	}
	if !a.confirmed(ctx) {
		return denied, dborderowner.ErrUnavailable
	}
	offer.ExpiresAt = a.expiry(offer.ExpiresAt)
	return offer, nil
}

func (d *databaseMetadataDispatch) CheckDatabaseDeclarations(ctx context.Context, q referencemeta.DatabaseDeclarationCheck) ([]service.BindingResult, error) {
	if ctx == nil {
		return nil, dborderowner.ErrUnavailable
	}
	if !time.Now().Before(q.Actor.ExpiresAt) {
		return nil, access.ErrUnauthenticated
	}
	denied := make([]service.BindingResult, len(q.Queries))
	for i, query := range q.Queries {
		denied[i].Query = query
	}
	if len(q.Queries) == 0 || q.Peer.Role != referencemeta.DatabaseDeclarationRole {
		return denied, nil
	}
	address := q.Queries[0].Address
	if q.Actor.AccountID != "" && q.Actor.AccountID != address.AccountID {
		return denied, nil
	}
	for _, query := range q.Queries {
		if query.Address != address || query.Kind != "database" {
			return denied, nil
		}
	}
	ctx, cancel := context.WithDeadline(ctx, q.Actor.ExpiresAt)
	defer cancel()
	ctx, a, err := d.acquire(ctx, dborderowner.Scope{InstallationID: q.InstallationID, Address: address})
	switch {
	case errors.Is(err, dborderowner.ErrNotFound):
		return denied, nil
	case err != nil:
		return nil, err
	}
	defer a.close()
	results, err := a.declaration.CheckDatabaseDeclarations(ctx, q)
	if err != nil {
		return nil, err
	}
	if !a.confirmed(ctx) {
		return nil, dborderowner.ErrUnavailable
	}
	return results, nil
}

func (d *databaseMetadataDispatch) ReadApprovedDatabaseBindings(ctx context.Context, request referencemeta.DatabaseWorkloadCheck) (referencemeta.DatabaseWorkloadObservation, error) {
	now := time.Now().UTC()
	denied := referencemeta.DatabaseWorkloadObservation{MeasuredAt: now, ExpiresAt: now.Add(time.Second)}
	q := request.Query
	s := q.Scope
	if s.VaultNamespace != d.vault.Namespace {
		return denied, nil
	}
	if q.Preparing() {
		if request.Peer.Role != referencemeta.DatabaseProvisionerRole || !s.ValidForPreparation() {
			return denied, nil
		}
	} else if (request.Peer.Role != referencemeta.DatabaseProvisionerRole && request.Peer.Role != referencemeta.DatabaseVerifierRole) || !s.Valid() {
		return denied, nil
	}
	ctx, a, err := d.acquire(ctx, databaseMetadataWorkloadScope(s))
	switch {
	case errors.Is(err, dborderowner.ErrNotFound):
		return denied, nil
	case err != nil:
		return referencemeta.DatabaseWorkloadObservation{}, err
	}
	defer a.close()
	observed, err := a.workload.ReadApprovedDatabaseBindings(ctx, request)
	if err != nil {
		return referencemeta.DatabaseWorkloadObservation{}, err
	}
	if !a.confirmed(ctx) {
		return referencemeta.DatabaseWorkloadObservation{}, dborderowner.ErrUnavailable
	}
	observed.ExpiresAt = a.expiry(observed.ExpiresAt)
	return observed, nil
}

func databaseMetadataWorkloadScope(s workloaddelivery.Scope) dborderowner.Scope {
	return dborderowner.Scope{InstallationID: s.InstallationID, Address: store.Address{
		AccountID: s.AccountID, ProjectID: s.ProjectID, ApplicationID: s.ApplicationID, EnvironmentID: s.EnvironmentID,
	}}
}
