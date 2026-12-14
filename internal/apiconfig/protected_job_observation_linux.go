//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type protectedJobObservation struct {
	OwnerID        string    `json:"ownerId"`
	ControllerID   string    `json:"controllerId"`
	PodCreatorUID  string    `json:"podCreatorUid,omitempty"`
	ActiveRunOwner ReadOwner `json:"activeRunOwner"`
}

func (cfg protectedWorkloadObservation) jobTargetID() string {
	if cfg.Job == nil {
		return ""
	}
	return cfg.TargetID
}

func (cfg protectedWorkloadObservation) openJob(installation, federationAudience string, profile protectedObservationProfile,
	endpoint vaultkv.Endpoint, budget time.Duration, reserved []string, identities []vaultRouteIdentity,
) (workloadfederation.DeliveryObservation, func(), error) {
	if err := cfg.validateJob(installation, federationAudience, endpoint, budget); err != nil {
		return nil, nil, err
	}
	var planConn, runConn, projectionConn ownerhttp.Config
	connections := []struct {
		owner ReadOwner
		dest  *ownerhttp.Config
	}{
		{cfg.PlanOwner, &planConn}, {cfg.Job.ActiveRunOwner, &runConn}, {cfg.ProjectionOwner, &projectionConn},
	}
	peers := slices.Clone(reserved)
	identities = slices.Clone(identities)
	for _, conn := range connections {
		if !exactHTTPSOrigin(conn.owner.Origin) || conn.owner.Origin == endpoint.Origin || slices.Contains(peers, conn.owner.PeerURI) {
			return nil, nil, errors.New("protected Job observation requires distinct pinned upstream owners")
		}
		peers = append(peers, conn.owner.PeerURI)
	}
	for _, conn := range connections {
		transport, err := loadWorkloadOwnerTransport(conn.owner, budget, peers...)
		if err != nil {
			return nil, nil, err
		}
		transport.MinTLSVersion = tls.VersionTLS13
		*conn.dest = transport
		identities = append(identities, vaultRouteIdentity{&conn.dest.ClientCertificate, x509.ExtKeyUsageClientAuth})
	}
	if err := separateVaultRouteIdentities(peers, identities); err != nil {
		return nil, nil, err
	}
	slot := cfg.Slot
	scope := jobledger.Scope{InstallationID: installation, OwnerID: cfg.Job.OwnerID, TargetID: cfg.TargetID,
		Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}}
	active, err := jobeffectapi.NewActiveRunClient(runConn)
	if err != nil {
		return nil, nil, err
	}
	projection, err := workloadfederation.NewWorkloadProjectionClient(workloadfederation.WorkloadProjectionClientConfig{
		InstallationID: installation, ClusterID: slot.ClusterID, Vault: endpoint, Owner: projectionConn, JobTargetID: cfg.TargetID,
	})
	if err != nil {
		return nil, nil, err
	}
	audit, err := workloadobservation.NewMetadataAuditFile(cfg.Audit.Path, cfg.Audit.WebhookName, slot.AccountID, cfg.Audit.PodCreator)
	if err != nil {
		return nil, nil, err
	}
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, nil, err
	}
	material, err := cfg.Material.load(installation, budget)
	if err != nil {
		return nil, nil, err
	}
	plans, err := jobplatform.NewProtectedJobDeliveryClient(jobplatform.ProtectedJobDeliveryClientConfig{
		Owner: planConn, Scope: scope, ControllerID: cfg.Job.ControllerID, ComponentID: slot.ComponentID,
	})
	if err != nil {
		return nil, nil, err
	}
	observer, err := workloadfederation.NewJobApprovalObserver(workloadfederation.JobApprovalObserverConfig{
		Scope: scope, ControllerID: cfg.Job.ControllerID, ComponentID: slot.ComponentID, ClusterID: slot.ClusterID,
		ProfileID: profile.ID, ProfileDigest: profile.Digest, ServiceAccountID: cfg.ServiceAccountID, ServiceAccountUID: slot.ServiceAccountUID,
		ClientID: cfg.ClientID, FederationTokenAudience: federationAudience, VaultAudience: profile.VaultAudience, Vault: endpoint,
		Kubernetes: kubeobserve.PodProvenanceConfig{Config: kubeobserve.Config{Origin: cfg.Kubernetes.Origin, RootCAs: roots,
			Namespace: slot.AccountID, MatchLabels: slot.SelectorLabels, Credentials: effectTokenFile(cfg.Kubernetes.TokenFile, true), Timeout: budget},
			NamespaceUID: kubeobserve.UID(slot.NamespaceUID)},
		Runtime: deploymentrender.JobPodRuntime{CarrierImage: cfg.Render.CarrierImage, RuntimeClassName: cfg.Render.RuntimeClassName,
			PodCreator: cfg.Audit.PodCreator, PodCreatorUID: cfg.Job.PodCreatorUID, Labels: slot.SelectorLabels,
			RunAsUser: int64(cfg.Render.RunAsUser), RunAsGroup: int64(cfg.Render.RunAsGroup)},
		AuditWebhook: cfg.Audit.WebhookName, Audit: audit, Plans: plans, ActiveJobs: active, Projection: projection, Material: material,
	})
	if err != nil {
		plans.Close()
		return nil, nil, err
	}
	return observer, plans.Close, nil
}

func (cfg protectedWorkloadObservation) validateJob(installation, federationAudience string, endpoint vaultkv.Endpoint, budget time.Duration) error {
	if cfg.Job == nil || budget <= 0 || budget > vaultkv.MaxOperationTime || !jwsv1.ValidID(installation) ||
		!jwsv1.ValidID(cfg.Job.OwnerID) || !jwsv1.ValidID(cfg.Job.ControllerID) || !jwsv1.ValidID(cfg.TargetID) ||
		!jwsv1.ValidID(cfg.ServiceAccountID) || !jwsv1.ValidID(cfg.ClientID) || !cfg.Render.ReadOnlyRootFilesystem ||
		!exactHTTPSOrigin(endpoint.Origin) || endpoint.AuthMode != vaultkv.AuthProtectedOAuth || endpoint.Validate() != nil {
		return errors.New("protected Job observation requires a pinned slot and protected runtime")
	}
	if cfg.WorkloadOwnerID != "" || cfg.Slot.DeploymentName != "" || cfg.Slot.DeploymentUID != "" || cfg.ManagedRoute != nil ||
		cfg.Controller != (effectController{}) || cfg.ProfileOwner != (ReadOwner{}) || cfg.FenceOwner != (ReadOwner{}) ||
		cfg.Registry != (registryOwnerUpstream{}) || cfg.Kubernetes.RetirementReadTokenFile != "" || cfg.Render.VaultAgentImage != "" ||
		cfg.Render.VaultAddress != "" || cfg.Render.VaultTLSSecret != "" || cfg.Render.VaultTLSCAFile != "" {
		return errors.New("protected Job observation requires a dedicated Job plan with native audit and active Job readback")
	}
	if !validMaterialPath(cfg.Kubernetes.TokenFile) || !validMaterialPath(cfg.Material.Kubernetes.ReadTokenFile) ||
		cfg.Kubernetes.TokenFile == cfg.Material.Kubernetes.ReadTokenFile {
		return errors.New("protected Job observation requires separate Kubernetes Pod and material credentials")
	}
	return cfg.validateMaterialPins(federationAudience, endpoint)
}
