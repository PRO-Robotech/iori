// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// OpenBaoPublicationAuthorityRead reads the exact key through the active native
// writer and binds the observation to that writer session. The installation
// supplies this read directly or through a trusted, authenticated transport.
type OpenBaoPublicationAuthorityRead func(context.Context, dborderowner.Key) (kindidentity.BaoDatabaseDataPKIConfirmation, error)

// OpenBaoPublicationActivationConfig is held by the installation's lease
// manager. The two database profiles authenticate as independent logins.
type OpenBaoPublicationActivationConfig struct {
	Registry                          dborderowner.Config
	MetadataDatabase, ManagerDatabase *pgxpool.Config
	WAL                               store.WALAuthority
	Signer                            string
	Enrollment                        databaseidentity.OpenBaoEnrollment
	ServerSPKISHA256                  [sha256.Size]byte
}

// OpenBaoPublicationActivation activates paired D5 and D6 leases for one
// installed Environment and one exact OpenBao provider incarnation.
type OpenBaoPublicationActivation struct {
	registry         dborderowner.Config
	reader           *dborderowner.MetadataReader
	manager          *dborderowner.OpenBaoPublicationActivator
	signer           string
	enrollment       databaseidentity.OpenBaoEnrollment
	serverSPKISHA256 [sha256.Size]byte
}

func OpenOpenBaoPublicationActivation(ctx context.Context, cfg OpenBaoPublicationActivationConfig) (*OpenBaoPublicationActivation, error) {
	if ctx == nil || !cfg.Registry.EnvironmentScoped || cfg.WAL == nil || !cfg.Enrollment.Valid() ||
		cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) || !jwsv1.ValidID(cfg.Signer) ||
		cfg.MetadataDatabase == nil || cfg.MetadataDatabase.ConnConfig == nil ||
		cfg.ManagerDatabase == nil || cfg.ManagerDatabase.ConnConfig == nil {
		return nil, dborderowner.ErrInvalid
	}
	readerLogin := cfg.MetadataDatabase.ConnConfig.User
	managerLogin := cfg.ManagerDatabase.ConnConfig.User
	if readerLogin == "" || managerLogin == "" || readerLogin == managerLogin || cfg.Signer == readerLogin || cfg.Signer == managerLogin {
		return nil, dborderowner.ErrInvalid
	}
	startup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	registry := cfg.Registry
	registry.VerifyAdmission, registry.VerifyResources, registry.VerifyPublication = nil, nil, nil
	reader, err := dborderowner.OpenMetadataReader(startup, cfg.MetadataDatabase, registry, cfg.WAL)
	if err != nil {
		return nil, err
	}
	manager, err := dborderowner.OpenOpenBaoPublicationActivator(startup, cfg.ManagerDatabase, cfg.WAL)
	if err != nil {
		reader.Close()
		return nil, err
	}
	return &OpenBaoPublicationActivation{
		registry: registry, reader: reader, manager: manager, signer: cfg.Signer,
		enrollment: cfg.Enrollment, serverSPKISHA256: cfg.ServerSPKISHA256,
	}, nil
}

func (a *OpenBaoPublicationActivation) Close() {
	a.manager.Close()
	a.reader.Close()
}

// Activate confirms a trusted reconciliation receipt through the live writer
// and independently obtains the publication under the manager's read-only
// metadata login. A lost response is recoverable by replaying the exact pair
// once fresh observations are available.
func (a *OpenBaoPublicationActivation) Activate(ctx context.Context, receipt kindidentity.BaoDatabasePublicationReceipt,
	read OpenBaoPublicationAuthorityRead,
) error {
	if a == nil || a.reader == nil || a.manager == nil || ctx == nil || read == nil {
		return dborderowner.ErrInvalid
	}
	if err := a.validateReceipt(receipt, time.Now()); err != nil {
		return err
	}
	ctx, stop := context.WithDeadline(ctx, receipt.Assignment.ValidUntil)
	defer stop()
	current, err := a.confirm(ctx, receipt, read)
	if err != nil {
		return err
	}
	guard := dborderowner.OpenBaoPublicationActivationGuard{
		Publication: current.Publication, WALGeneration: current.Assignment.WALGeneration, ValidUntil: current.Assignment.ValidUntil,
		Confirm: func(ctx context.Context) (time.Time, error) {
			after, err := a.confirm(ctx, receipt, read)
			if err != nil {
				return time.Time{}, err
			}
			if after.Publication != current.Publication {
				return time.Time{}, dborderowner.ErrDenied
			}
			return after.Assignment.ValidUntil, nil
		},
	}
	return a.manager.ActivateDatabasePublication(ctx, a.reader, receipt.Key, a.signer, receipt.Metadata, receipt.Data, guard)
}

func (a *OpenBaoPublicationActivation) validateReceipt(receipt kindidentity.BaoDatabasePublicationReceipt, now time.Time) error {
	assignment, pin, key := receipt.Assignment, receipt.Data.Pin, receipt.Key
	if !databaseidentity.ValidRequestID(key.RequestID) || !workloaddelivery.ValidMaterialDigest(receipt.SourceDigest) ||
		!jwsv1.ValidJTI(assignment.WriterSessionID) || !jwsv1.ValidID(assignment.AssignmentID) ||
		assignment.AssignmentGeneration < 1 || assignment.AssignmentRevision < 1 || assignment.WALGeneration == 0 ||
		!ids.IsValid(assignment.WorkloadServiceAccountID, "sva") || !ids.IsValid(assignment.WorkloadClientID, "soc") {
		return dborderowner.ErrInvalid
	}
	if assignment.ObservedAt.IsZero() || assignment.ObservedAt.After(now) || !now.Before(assignment.ValidUntil) ||
		assignment.ValidUntil.After(assignment.ObservedAt.Add(dborderowner.DatabaseProviderProbeLifetime)) {
		return dborderowner.ErrUnavailable
	}
	scope := a.registry.Scope
	address := scope.Address
	source := databaseidentity.SourceID(scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, key.RequestID)
	if key.Scope != scope || assignment.Scope != scope || pin.Scope != scope || pin.Vault != a.registry.Vault ||
		pin.ServerSPKISHA256 != a.serverSPKISHA256 || pin.Enrollment.Enrollment != a.enrollment ||
		assignment.EnrollmentGeneration != a.enrollment.Generation || pin.Enrollment.SourceID != source ||
		pin.Path != a.registry.VaultPathPrefix+"/"+source || pin.Enrollment.TokenTTL != dborderowner.OpenBaoDatabaseDataMaxTokenTTL ||
		!pin.Enrollment.PolicyExpiresAt.IsZero() {
		return dborderowner.ErrDenied
	}
	return nil
}

func (a *OpenBaoPublicationActivation) confirm(ctx context.Context, receipt kindidentity.BaoDatabasePublicationReceipt,
	read OpenBaoPublicationAuthorityRead,
) (kindidentity.BaoDatabaseDataPKIConfirmation, error) {
	var none kindidentity.BaoDatabaseDataPKIConfirmation
	if ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	started := time.Now()
	fact, err := read(ctx, receipt.Key)
	now := time.Now()
	assignment := fact.Assignment
	if err != nil || ctx.Err() != nil || assignment.ObservedAt.Before(started) || assignment.ObservedAt.After(now) ||
		!now.Before(assignment.ValidUntil) || assignment.ValidUntil.After(assignment.ObservedAt.Add(dborderowner.DatabaseProviderProbeLifetime)) {
		return none, dborderowner.ErrUnavailable
	}
	expected := receipt.Assignment
	assignment.ObservedAt, assignment.ValidUntil = expected.ObservedAt, expected.ValidUntil
	publication, pin := &fact.Publication, receipt.Data.Pin
	if assignment != expected || fact.ServerSPKISHA256 != a.serverSPKISHA256 ||
		publication.Key != receipt.Key || publication.SourceDigest != receipt.SourceDigest ||
		publication.Vault != a.registry.Vault || publication.Enrollment != a.enrollment ||
		publication.Resources.ClusterID != a.registry.ClusterID || publication.Resources.NamespaceUID != a.registry.NamespaceUID ||
		publication.Binding.SourceID != pin.Enrollment.SourceID || publication.Binding.LogicalVersion != "initial" ||
		publication.Binding.Reference != (workloaddelivery.Reference{Path: pin.Path, Version: "1"}) {
		return none, dborderowner.ErrDenied
	}
	publication.PublishedAt = publication.PublishedAt.UTC()
	return fact, nil
}
