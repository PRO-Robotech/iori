// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"fmt"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/dbmigrationapi"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func specRules(cfg Config, bindings service.BindingAuthority) service.SpecRules {
	rules := service.SpecRules{
		CurrentVersion: spec.Version4, Normalize: spec.NormalizeV1, SelectWriteVersion: spec.WriteVersion,
	}
	if owners := cfg.ReferenceOwners; owners != nil && !owners.EmptyDatabases {
		rules.DatabaseInstallationID = owners.InstallationID
		if database, ok := bindings.(*referencemeta.DatabaseClient); owners.InstallationID != "" && ok && database != nil {
			rules.OffersDatabase = database.CheckDatabaseOffer
		}
	}
	return rules
}

func assembleService(repo *store.Store, public *access.Kaname, cfg Config, owners Authorities, vault *vaultkv.Client) (*service.Service, error) {
	svc, err := service.New(repo, public, owners.Registration, owners.Manifests, cfg.Preconditions, specRules(cfg, owners.Bindings))
	if err != nil {
		return nil, err
	}
	// A controller admitted separately on the public listener still uses the
	// same bucket and policy as its private calls.
	controllers := make(map[string]struct{}, len(cfg.PrivateKaname.ServiceAccountClients))
	for _, subject := range cfg.PrivateKaname.ServiceAccountClients {
		controllers["service_account:"+subject] = struct{}{}
	}
	configuration := []struct {
		name  string
		apply func(*service.Service) (*service.Service, error)
	}{
		{"shared request quota", func(s *service.Service) (*service.Service, error) {
			return s.WithRequestQuota(func(ctx context.Context, subject string, address store.Address, mutation bool) (time.Duration, error) {
				_, controller := controllers[subject]
				return repo.SpendRequestQuota(ctx, subject, address, mutation, controller)
			})
		}},
		{"reservations", func(s *service.Service) (*service.Service, error) {
			return s.WithReservations(repo, owners.Reservations)
		}},
		{"registration confirmations", func(s *service.Service) (*service.Service, error) {
			return s.WithConfirmation(service.ConfirmationConfig{
				Registry: owners.RegistrationFacts, Initiators: public, Proofs: cfg.Registration.Proofs, NativeOnly: cfg.Registration.NativeOnly,
				Provisioners: cfg.Registration.Provisioners, CatalogRevision: cfg.Registration.CatalogRevision,
				ModelRevision: cfg.Registration.ModelRevision, ModelDigest: cfg.Registration.ModelDigest,
			})
		}},
		{"catalog", func(s *service.Service) (*service.Service, error) { return s.WithCatalog(repo, cfg.Cursors) }},
		{"history", func(s *service.Service) (*service.Service, error) { return s.WithHistory(repo, cfg.Cursors) }},
		{"audit", func(s *service.Service) (*service.Service, error) { return s.WithAudit(repo, cfg.Cursors) }},
		{"route references", func(s *service.Service) (*service.Service, error) { return s.WithRouteReferences(owners.Routes) }},
		{"binding references", func(s *service.Service) (*service.Service, error) {
			return s.WithBindingReferences(owners.Bindings)
		}},
		{"Vault resources", func(s *service.Service) (*service.Service, error) {
			return s.WithVaultResources(repo, vault, owners.VaultRegistration, cfg.VaultKeys, cfg.Cursors)
		}},
	}
	for _, stage := range configuration {
		svc, err = stage.apply(svc)
		if err != nil {
			return nil, fmt.Errorf("configure %s: %w", stage.name, err)
		}
	}
	if cfg.EmptyControllerCatalog {
		svc, err = svc.WithRevisionStatusReads(repo)
		if err != nil {
			return nil, fmt.Errorf("configure revision status reads: %w", err)
		}
	} else {
		svc, err = svc.WithAssignments(repo, owners.Assignments, cfg.Cursors)
		if err != nil {
			return nil, fmt.Errorf("configure controller assignments: %w", err)
		}
		svc, err = svc.WithAssignmentBarriers(repo, cfg.AssignmentProof)
		if err != nil {
			return nil, fmt.Errorf("configure assignment barriers: %w", err)
		}
		if transition := cfg.TrustedBuildTransition; transition != nil {
			svc, err = svc.WithTrustedBuildTransitionProofs(transition.InstallationID, transition.Proofs)
			if err != nil {
				return nil, fmt.Errorf("configure trusted-build transition proofs: %w", err)
			}
		}
		svc, err = svc.WithStatusReports(repo, owners.StatusEvidence)
		if err != nil {
			return nil, fmt.Errorf("configure status reports: %w", err)
		}
	}
	if cfg.EnvironmentWithdrawal != nil {
		svc, err = svc.WithEnvironmentWithdrawal(repo, *cfg.EnvironmentWithdrawal)
		if err != nil {
			return nil, fmt.Errorf("configure environment withdrawal: %w", err)
		}
	}
	if cfg.ApplicationMetrics != nil {
		svc, err = svc.WithApplicationMetrics(cfg.ApplicationMetrics)
		if err != nil {
			return nil, err
		}
	}
	if cfg.WorkloadUsage != nil {
		svc, err = svc.WithWorkloadUsage(repo, cfg.WorkloadUsage, cfg.WorkloadUsageCluster)
		if err != nil {
			return nil, err
		}
	}
	if cfg.IngressLogs != nil {
		svc, err = svc.WithIngressLogs(cfg.IngressLogs)
		if err != nil {
			return nil, err
		}
	}
	if cfg.DatabaseOrderStatus != nil {
		svc, err = svc.WithDatabaseOrderStatus(cfg.DatabaseOrderStatus)
		if err != nil {
			return nil, fmt.Errorf("configure database order status: %w", err)
		}
	}
	if cfg.DatabaseMetrics != nil {
		svc, err = svc.WithDatabaseMetrics(cfg.DatabaseMetrics)
		if err != nil {
			return nil, fmt.Errorf("configure database metrics: %w", err)
		}
	}
	if cfg.DatabaseMigration != nil {
		authority, err := dbmigrationapi.New(cfg.DatabaseMigration, public, svc)
		if err != nil {
			return nil, fmt.Errorf("database migration authority: %w", err)
		}
		svc, err = svc.WithDatabaseMigration(authority)
		if err != nil {
			return nil, fmt.Errorf("database migration service: %w", err)
		}
	}
	if cfg.WorkloadLogs != nil {
		return svc.WithWorkloadLogs(cfg.WorkloadLogs)
	}
	return svc, nil
}
