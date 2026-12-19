// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

type assignmentDatabaseOrderRegistry struct {
	InfraNamespaceUID string   `json:"infraNamespaceUid"`
	RequiredPlatforms []string `json:"requiredPlatforms"`
}

func (w *loadedAssignmentInstallationWorkload) databaseOrderReconciler(cfg assignmentControllerConfig, transport controllerclient.Config,
	targets workloadfederation.ActiveTargetReader,
) (func(context.Context, fenceproof.Address) error, error) {
	profile := w.config.DatabaseOrderRegistry
	if profile == nil {
		return nil, nil
	}
	reader, ok := targets.(dborderbridge.TargetReader)
	if !ok || reader == nil || w.embedded == nil || w.embedded.wal == nil ||
		w.embedded.local == nil || w.embedded.local.preparation == nil ||
		w.config.NativeAdmission == nil || !slices.Equal(profile.RequiredPlatforms, []string{"linux/amd64"}) ||
		w.owner.Kind != "workloads" || w.owner.TargetID != w.embedded.pin.Target.TargetID ||
		transport.ControllerID != cfg.Iori.ControllerID || transport.AccountID != cfg.Iori.AccountID {
		return nil, errors.New("database registry requires the installed native controller and ordinary workload profile")
	}
	controller, home := reader.BoundController()
	preparation := w.embedded.local.preparation
	if controller == "" || controller != transport.ControllerID || home == "" || home != transport.AccountID ||
		preparation.clusterID == "" || preparation.clusterID != w.config.ClusterID || preparation.material.VaultAudience == "" {
		return nil, errors.New("database registry controller or federation binding mismatch")
	}
	registry := dborderbridge.InstallationRegistry{
		InstallationID: cfg.InstallationID, ControllerID: controller, HomeAccountID: home, ClusterID: w.config.ClusterID,
		VaultAudience: preparation.material.VaultAudience, Targets: reader, Workload: dborderbridge.InstallationWorkloadTarget{
			TargetID: w.owner.TargetID, ComponentID: w.owner.WorkloadComponentID, RequiredPlatforms: slices.Clone(profile.RequiredPlatforms),
		},
	}
	// The same component certificate is mapped to a separate, non-inheriting
	// registrar login. Load the projected key pair afresh for each operation.
	return func(ctx context.Context, address fenceproof.Address) error {
		database, err := w.embedded.effect.Database.Load()
		if err != nil {
			return err
		}
		registrar, err := assignmentRegistrarDatabase(database)
		if err != nil {
			return err
		}
		// This callback is a bounded registration attempt. The confirmed pair
		// and binding are the inputs for a separate assignment lifetime.
		_, err = registry.ReconcileEnrollment(ctx, store.Address(address), registrar, w.embedded.wal)
		return err
	}, nil
}

func assignmentRegistrarDatabase(config *pgxpool.Config) (*pgxpool.Config, error) {
	return databaseOrderComponentLogin(config, databaseOrderRegistrar)
}

type databaseOrderLogin uint8

const (
	databaseOrderRegistrar databaseOrderLogin = iota + 1
	databaseOrderDirectory
)

// Only installed component credentials can select an initial registry role.
// No DSN, role name or client certificate comes from the workload request.
func databaseOrderComponentLogin(config *pgxpool.Config, role databaseOrderLogin) (*pgxpool.Config, error) {
	invalid := errors.New("database registry requires the component's certificate-only primary connection")
	var source, cn, destination string
	switch role {
	case databaseOrderRegistrar:
		source, cn, destination = "iori_workload_fence", "iori_controller", "iori_db_order_scope_registrar"
	case databaseOrderDirectory:
		source, cn, destination = "iori_vault_workload_guard", "iori_proxy", "iori_db_order_scope_directory"
	default:
		return nil, invalid
	}
	if config == nil || config.ConnConfig == nil {
		return nil, invalid
	}
	conn := config.ConnConfig
	tls := conn.TLSConfig
	if conn.Database != "iori" || conn.User != source || conn.Password != "" ||
		conn.Host == "" || len(conn.Fallbacks) != 0 || tls == nil || tls.RootCAs == nil || tls.InsecureSkipVerify ||
		tls.ServerName != conn.Host || len(tls.Certificates) != 1 || len(tls.Certificates[0].Certificate) == 0 ||
		tls.Certificates[0].PrivateKey == nil {
		return nil, invalid
	}
	leaf, err := x509.ParseCertificate(tls.Certificates[0].Certificate[0])
	if err != nil || leaf.Subject.CommonName != cn || leaf.IsCA {
		return nil, invalid
	}
	db := config.Copy()
	db.ConnConfig.User = destination
	db.MinConns, db.MinIdleConns, db.MaxConns = 0, 0, 1
	return db, nil
}
