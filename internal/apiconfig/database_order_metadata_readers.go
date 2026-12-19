// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
)

type databaseMetadataReaders struct {
	roots       *x509.CertPool
	wal         store.WALAuthority
	timeout     time.Duration
	registered  DatabaseRegistrationRuntime
	clients     *databaseRegistrationClients
	declaration referencemeta.DatabaseDeclarationAuthority
	workload    dborderowner.ApproveDatabaseWorkload
}

func readOnlyDatabaseMetadataRegistry(registry dborderowner.Config) bool {
	return registry.VerifyAdmission == nil && registry.VerifyResources == nil && registry.VerifyPublication == nil
}

func (r databaseMetadataReaders) openDynamic(ctx context.Context, scoped DatabaseMetadataScope) (databaseMetadataAuthorities, error) {
	pool, err := databaseMetadataRequestPool(scoped.Database)
	if err != nil || scoped.Probe == nil {
		return databaseMetadataAuthorities{}, dborderowner.ErrUnavailable
	}
	scoped.Database = pool
	return r.open(ctx, scoped, false)
}

func (r databaseMetadataReaders) open(ctx context.Context, scoped DatabaseMetadataScope, startup bool) (_ databaseMetadataAuthorities, err error) {
	registry := scoped.Registry
	if !readOnlyDatabaseMetadataRegistry(registry) {
		return databaseMetadataAuthorities{}, dborderowner.ErrInvalid
	}
	observe, err := dborderowner.NewOpenBaoDatabaseBindingObserver(dborderowner.OpenBaoDatabaseBindingConfig{
		Scope: registry.Scope, Vault: registry.Vault, VaultPathPrefix: registry.VaultPathPrefix,
		RootCAs: r.roots, Timeout: r.timeout, Issue: scoped.Issue, EnvironmentScoped: registry.EnvironmentScoped,
	})
	if err != nil {
		return databaseMetadataAuthorities{}, err
	}
	reader, err := dborderowner.OpenMetadataReader(ctx, scoped.Database, registry, r.wal)
	if err != nil {
		return databaseMetadataAuthorities{}, err
	}
	defer func() {
		if err != nil {
			reader.Close()
		}
	}()

	a := databaseMetadataAuthorities{close: reader.Close}
	if r.clients != nil {
		authority, offers, err := r.clients.metadata(r.registered, scoped, reader, observe)
		if err != nil {
			return databaseMetadataAuthorities{}, err
		}
		a.declaration, a.workload, a.offers = authority, authority, offers
	} else {
		authority, err := reader.Metadata(r.declaration, r.workload, observe)
		if err != nil {
			return databaseMetadataAuthorities{}, err
		}
		if r.declaration != nil {
			a.declaration = authority
		}
		if r.workload != nil {
			a.workload = authority
		}
	}
	// Offers independently check readiness before probing the provider.
	// Declarations and workload reads check the scoped WAL on FindBinding.
	if startup {
		if err := reader.ConfirmReadiness(ctx); err != nil {
			return databaseMetadataAuthorities{}, err
		}
	}
	return a, nil
}

func databaseMetadataRequestPool(configuration *pgxpool.Config) (*pgxpool.Config, error) {
	if configuration == nil || configuration.ConnConfig == nil {
		return nil, dborderowner.ErrInvalid
	}
	for _, fallback := range configuration.ConnConfig.Fallbacks {
		if fallback == nil {
			return nil, dborderowner.ErrInvalid
		}
	}
	empty := x509.NewCertPool()
	valid := func(host string, cfg *tls.Config) bool {
		return cfg != nil && cfg.RootCAs != nil && !cfg.RootCAs.Equal(empty) && useDatabaseTrust(host, cfg, cfg.RootCAs)
	}
	pool := configuration.Copy()
	if !valid(pool.ConnConfig.Host, pool.ConnConfig.TLSConfig) {
		return nil, dborderowner.ErrInvalid
	}
	for _, fallback := range pool.ConnConfig.Fallbacks {
		if !valid(fallback.Host, fallback.TLSConfig) {
			return nil, dborderowner.ErrInvalid
		}
	}
	pool.MaxConns, pool.MinConns, pool.MinIdleConns = 1, 0, 0
	return pool, nil
}
