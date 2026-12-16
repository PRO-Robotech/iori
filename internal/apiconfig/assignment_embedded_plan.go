// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

type assignmentEmbeddedLocalPlan struct {
	Database    Database                           `json:"database"`
	ProfileID   string                             `json:"profileId"`
	Material    workloadPlanMaterialAuthority      `json:"material"`
	Preparation *assignmentWorkloadPlanPreparation `json:"preparation,omitempty"`
}

type loadedAssignmentLocalPlan struct {
	profile     string
	material    effectreadback.WorkloadProfileVerifier
	preparation *loadedWorkloadPlanPreparation
	storage     *workloadplans.PostgresStore
	close       func()
}

func (cfg assignmentControllerConfig) openEmbeddedLocalPlan(ctx context.Context, embedded *assignmentEmbeddedWorkload,
	effects *pgxpool.Config, wal *walauthority.Client, budget time.Duration,
	origins, identities map[string]bool, identityCredential kubeobserve.CredentialProvider,
) (*loadedAssignmentLocalPlan, error) {
	plan := embedded.LocalPlan
	installation := cfg.AccountTemplate
	if installation == nil || installation.InstallationWorkload == nil ||
		plan.Material.ClusterID != installation.InstallationWorkload.ClusterID || !jwsv1.ValidID(plan.ProfileID) {
		return nil, errors.New("embedded local plan requires an installed workload profile in the same cluster")
	}
	kube := cfg.Iori.FederatedCredential.Kubernetes
	if plan.Material.Kubernetes.Origin != kube.Origin || plan.Material.Kubernetes.CAFile != kube.CAFile {
		return nil, errors.New("embedded local plan material must use the installed Kubernetes API and trust")
	}
	readTokenFile := plan.Material.Kubernetes.ReadTokenFile
	for _, path := range []string{embedded.Database.DSNFile, embedded.Registry.PasswordFile, embedded.Signer.SeedFile,
		embedded.KubernetesTokenFile, kube.TokenFile,
		installation.InstallationWorkload.IdentityTokenFile, installation.InstallationWorkload.DeploymentTokenFile} {
		if plan.Database.DSNFile == path || (readTokenFile != "" && readTokenFile == path) {
			return nil, errors.New("embedded local plan requires separate database and material reader credentials")
		}
	}
	if readTokenFile == plan.Database.DSNFile ||
		plan.Material.ProtectedOwnerOrigin == "" || plan.Material.ProtectedOwnerCADigest == "" {
		return nil, errors.New("embedded local plan requires separate credentials and protected delivery material")
	}
	database, err := plan.Database.Load()
	if err != nil {
		return nil, err
	}
	db, effect := database.ConnConfig, effects.ConnConfig
	if db.User != "iori_workload_plan" || effect.User != "iori_workload_fence" || db.Database != "iori" ||
		effect.Database != db.Database || db.Host != effect.Host || db.Port != effect.Port ||
		len(db.Fallbacks) != 0 || len(effect.Fallbacks) != 0 {
		return nil, errors.New("embedded local plan requires the separate iori_workload_plan login on the workload CNPG endpoint")
	}
	loaded := &loadedAssignmentLocalPlan{profile: plan.ProfileID}
	if plan.Preparation == nil {
		loaded.material, err = plan.Material.load(cfg.InstallationID, budget)
	} else {
		loaded.preparation, err = plan.Preparation.load(cfg.InstallationID, plan.Material, budget, origins, identities, identityCredential)
	}
	if err != nil {
		return nil, err
	}
	if readTokenFile != "" {
		readCtx, cancel := context.WithTimeout(ctx, budget)
		token, err := effectTokenFile(readTokenFile, true)(readCtx)
		cancel()
		if err != nil || token == "" {
			return nil, errors.New("embedded local plan material reader credential unavailable")
		}
	}
	// The controller can start before the database client policy has opened.
	startup, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	storage, err := workloadplans.OpenPostgresStoreWithRetry(startup, database, wal, budget)
	if err != nil {
		return nil, err
	}
	loaded.storage, loaded.close = storage, storage.Close
	return loaded, nil
}

func (p *loadedAssignmentLocalPlan) bind(owner *workloadfence.Owner, component string) (*workloadplanapproval.Reader, error) {
	fence, err := effectreadback.NewLocalWorkloadFenceReader(owner)
	if err != nil {
		return nil, err
	}
	return workloadplanapproval.NewReader(workloadplanapproval.ReaderConfig{Key: owner.Key(), ComponentID: component,
		ProfileID: p.profile, Fence: fence, Material: p.material, Store: p.storage})
}

type embeddedPlanReaderFunc func(context.Context, effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error)

func (f embeddedPlanReaderFunc) ReadWorkloadPlan(ctx context.Context, query effectreadback.WorkloadPlanQuery) (*effectreadback.WorkloadPlan, error) {
	return f(ctx, query)
}
