// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

const databasePublicationManagerLogin = "iori_db_order_lease_manager"

// AssignmentDatabasePublicationActivation supplies only the delivery
// credentials for activating a published database binding. The metadata
// certificate authenticates the reader enrolled in the live assignment.
type AssignmentDatabasePublicationActivation struct {
	ManagerDatabase  Database `json:"managerDatabase"`
	MetadataDatabase Database `json:"metadataDatabase"`
	Signer           string   `json:"signer"`
}

type assignmentDatabasePublicationActivation struct {
	manager, metadata *pgxpool.Config
	signer            string
}

func (cfg AssignmentDatabasePublicationActivation) load() (*assignmentDatabasePublicationActivation, error) {
	manager, err := cfg.ManagerDatabase.Load()
	if err != nil {
		return nil, err
	}
	metadata, err := cfg.MetadataDatabase.Load()
	if err != nil {
		return nil, err
	}
	managerPin, readerPin := databasePublicationSQLClientPin(manager), databasePublicationSQLClientPin(metadata)
	if cfg.Signer != "iori_db_order_lease" || manager.ConnConfig.User != databasePublicationManagerLogin ||
		metadata.ConnConfig.User != "iori_db_order_reader" || manager.ConnConfig.Database != "iori" ||
		manager.ConnConfig.Database != metadata.ConnConfig.Database || manager.ConnConfig.Host != metadata.ConnConfig.Host ||
		manager.ConnConfig.Port != metadata.ConnConfig.Port || !manager.ConnConfig.TLSConfig.RootCAs.Equal(metadata.ConnConfig.TLSConfig.RootCAs) ||
		managerPin == ([sha256.Size]byte{}) || readerPin == ([sha256.Size]byte{}) || managerPin == readerPin {
		return nil, dborderowner.ErrInvalid
	}
	manager.MinConns, manager.MinIdleConns, manager.MaxConns = 0, 0, 1
	metadata.MinConns, metadata.MinIdleConns, metadata.MaxConns = 0, 0, 1
	manager.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		const query = `SELECT session_user = $1::name AND current_user = session_user AND EXISTS (
			SELECT FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid() AND ssl AND client_dn IS NOT NULL)`
		var allowed bool
		if err := conn.QueryRow(ctx, query, databasePublicationManagerLogin).Scan(&allowed); err != nil || !allowed {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return &assignmentDatabasePublicationActivation{manager: manager, metadata: metadata, signer: cfg.Signer}, nil
}

func databasePublicationSQLClientPin(cfg *pgxpool.Config) [sha256.Size]byte {
	if cfg == nil || cfg.ConnConfig == nil {
		return [sha256.Size]byte{}
	}
	connection := cfg.ConnConfig
	tls := connection.TLSConfig
	if connection.Password != "" || len(connection.Fallbacks) != 0 || tls == nil || len(tls.Certificates) != 1 ||
		len(tls.Certificates[0].Certificate) == 0 || tls.Certificates[0].PrivateKey == nil {
		return [sha256.Size]byte{}
	}
	leaf, err := x509.ParseCertificate(tls.Certificates[0].Certificate[0])
	if err != nil || leaf.IsCA {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
}

type activateScopedDatabasePublication func(context.Context, kindidentity.BaoDatabasePublicationReceipt, OpenBaoPublicationAuthorityRead) error

func (cfg *assignmentDatabasePublicationActivation) bind(config dborderbridge.NativeOwnerConfig,
	pair dborderowner.ScopeEnrollment,
) (activateScopedDatabasePublication, error) {
	writer, reader, err := dborderowner.ScopeProviderLoginNames(pair.Scope, pair.Generation)
	if err != nil || pair.Scope != config.Registry.Scope || writer != pair.Writer.Name || reader != pair.Reader.Name ||
		pair.Writer.OID == 0 || pair.Reader.OID == 0 || pair.Writer.OID == pair.Reader.OID {
		return nil, dborderowner.ErrDenied
	}
	writerPin := databasePublicationSQLClientPin(config.Database)
	if writerPin == ([sha256.Size]byte{}) || writerPin == databasePublicationSQLClientPin(cfg.metadata) ||
		writerPin == databasePublicationSQLClientPin(cfg.manager) {
		return nil, dborderowner.ErrDenied
	}
	bao := config.OpenBao
	activation := OpenBaoPublicationActivationConfig{
		Registry: config.Registry, ManagerDatabase: cfg.manager, MetadataDatabase: pinAssignmentDatabaseScopeLogin(cfg.metadata.Copy(), pair.Reader),
		WAL: config.WAL, Signer: cfg.signer, ServerSPKISHA256: bao.Broker.ServerSPKISHA256,
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: bao.Enrollment.Generation,
			NamespaceID: bao.NativeIssuer.Audit.NamespaceID, MountAccessor: bao.NativeIssuer.Audit.MountAccessor},
	}
	activation.Registry.VerifyAdmission, activation.Registry.VerifyResources, activation.Registry.VerifyPublication = nil, nil, nil
	return func(ctx context.Context, receipt kindidentity.BaoDatabasePublicationReceipt, read OpenBaoPublicationAuthorityRead) error {
		owner, err := OpenOpenBaoPublicationActivation(ctx, activation)
		if err != nil {
			return err
		}
		defer owner.Close()
		return owner.Activate(ctx, receipt, read)
	}, nil
}
