// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"fmt"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func assembleService(repo *store.Store, public *access.Kaname, cfg Config, owners Authorities, vault *vaultkv.Client) (*service.Service, error) {
	svc, err := service.New(repo, public, owners.Registration, owners.Manifests, cfg.Preconditions,
		service.SpecRules{CurrentVersion: spec.Version3, Normalize: spec.NormalizeV1})
	if err != nil {
		return nil, err
	}
	configuration := []struct {
		name  string
		apply func(*service.Service) (*service.Service, error)
	}{
		{"reservations", func(s *service.Service) (*service.Service, error) {
			return s.WithReservations(repo, owners.Reservations)
		}},
		{"registration confirmations", func(s *service.Service) (*service.Service, error) {
			return s.WithConfirmation(service.ConfirmationConfig{
				Registry: owners.RegistrationFacts, Initiators: public, Proofs: cfg.Registration.Proofs,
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
		{"controller assignments", func(s *service.Service) (*service.Service, error) {
			return s.WithAssignments(repo, owners.Assignments, cfg.Cursors)
		}},
		{"assignment barriers", func(s *service.Service) (*service.Service, error) {
			return s.WithAssignmentBarriers(repo, cfg.AssignmentProof)
		}},
		{"status reports", func(s *service.Service) (*service.Service, error) {
			return s.WithStatusReports(repo, owners.StatusEvidence)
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
	return svc, nil
}
