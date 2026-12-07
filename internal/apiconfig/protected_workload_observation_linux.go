// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

// protectedWorkloadObservation contains only read-side dependencies. The
// delivery owner and the Vault route each install their own copy and separate
// client identities. Only the delivery owner receives the proof signing key.
type protectedWorkloadObservation struct {
	WorkloadOwnerID  string                        `json:"workloadOwnerId"`
	TargetID         string                        `json:"targetId"`
	ServiceAccountID string                        `json:"serviceAccountId"`
	ClientID         string                        `json:"clientId"`
	Slot             effectSlot                    `json:"slot"`
	Kubernetes       effectKubernetes              `json:"kubernetes"`
	Audit            nativeWorkloadAudit           `json:"audit"`
	Render           effectRendering               `json:"render"`
	Registry         registryOwnerUpstream         `json:"registry"`
	Controller       effectController              `json:"controller"`
	PlanOwner        ReadOwner                     `json:"planOwner"`
	ProfileOwner     ReadOwner                     `json:"profileOwner"`
	FenceOwner       ReadOwner                     `json:"fenceOwner"`
	ProjectionOwner  ReadOwner                     `json:"projectionOwner"`
	Material         workloadPlanMaterialAuthority `json:"material"`
	ManagedRoute     *nativeWorkloadRoute          `json:"managedRoute,omitempty"`
	Job              *protectedJobObservation      `json:"job,omitempty"`
}

type protectedObservationProfile struct {
	ID, Digest, VaultAudience string
}

type protectedWorkloadTransports struct {
	controller, plan, profile, fence, projection ownerhttp.Config
}

func (cfg protectedWorkloadObservation) open(installation, federationAudience string, profile protectedObservationProfile,
	endpoint vaultkv.Endpoint, budget time.Duration,
	reservedPeers []string, identities []vaultRouteIdentity,
) (observer workloadfederation.DeliveryObservation, release func(), err error) {
	if cfg.Job != nil {
		return cfg.openJob(installation, federationAudience, profile, endpoint, budget, reservedPeers, identities)
	}
	if err := cfg.validate(installation, federationAudience, endpoint, budget); err != nil {
		return nil, nil, err
	}
	transports, err := cfg.transports(budget, reservedPeers, identities)
	if err != nil {
		return nil, nil, err
	}
	slot := cfg.Slot
	key := workloadfence.Key{InstallationID: installation, OwnerID: cfg.WorkloadOwnerID, TargetID: cfg.TargetID,
		Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}}
	material, err := cfg.Material.load(installation, budget)
	if err != nil {
		return nil, nil, err
	}
	target := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	plans, err := effectreadback.NewWorkloadPlanClient(effectreadback.WorkloadPlanConfig{
		InstallationID: installation, Target: target, Owner: transports.plan,
	})
	if err != nil {
		return nil, nil, err
	}
	profiles, err := effectreadback.NewWorkloadProfileReader(effectreadback.WorkloadPlanConfig{
		InstallationID: installation, Target: target, Owner: transports.profile, OrderedProfileRead: true,
	}, material)
	if err != nil {
		return nil, nil, err
	}
	fence, err := effectreadback.NewWorkloadFenceClient(effectreadback.WorkloadPlanConfig{
		InstallationID: installation, Target: target, Owner: transports.fence,
	})
	if err != nil {
		return nil, nil, err
	}
	projection, err := workloadfederation.NewWorkloadProjectionClient(workloadfederation.WorkloadProjectionClientConfig{
		InstallationID: installation, ClusterID: slot.ClusterID, Vault: endpoint, Owner: transports.projection,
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
	images, err := cfg.Registry.open(budget)
	if err != nil {
		return nil, nil, err
	}
	var controller *controllertarget.Client
	closeAll := sync.OnceFunc(func() {
		if controller != nil {
			_ = controller.Close()
		}
		images.Close()
	})
	defer func() {
		if err != nil {
			closeAll()
		}
	}()
	renderer, err := (nativeWorkloadSamplerConfig{Slot: slot, Render: cfg.Render, ManagedRoute: cfg.ManagedRoute}).renderer(key, images)
	if err != nil {
		return nil, nil, err
	}
	read := transports.controller
	controller, err = controllertarget.Open(controllertarget.Config{
		Origin: read.Origin, PeerURI: read.PeerURI, RootCAs: read.RootCAs, ClientCertificate: read.ClientCertificate,
		Timeout: budget, Credential: effectTokenFile(cfg.Controller.BearerFile, false), ControllerID: cfg.Controller.ID,
		AccountID: slot.AccountID, PrivateAudience: cfg.Controller.PrivateAudience,
	})
	if err != nil {
		return nil, nil, err
	}
	kube := kubeobserve.PodProvenanceConfig{
		Config: kubeobserve.Config{Origin: cfg.Kubernetes.Origin, RootCAs: roots, Namespace: slot.AccountID,
			MatchLabels: slot.SelectorLabels, Credentials: effectTokenFile(cfg.Kubernetes.TokenFile, true), Timeout: budget},
		NamespaceUID: kubeobserve.UID(slot.NamespaceUID),
		Deployment: &kubeobserve.DeploymentProvenancePin{Name: slot.DeploymentName, UID: kubeobserve.UID(slot.DeploymentUID),
			ServiceAccountName: slot.ApplicationID, ServiceAccountUID: kubeobserve.UID(slot.ServiceAccountUID)},
	}
	observer, err = workloadfederation.NewApprovalObserver(workloadfederation.ApprovalObserverConfig{
		Key: key, ClusterID: slot.ClusterID, ComponentID: slot.ComponentID, ServiceAccountID: cfg.ServiceAccountID,
		ClientID: cfg.ClientID, FederationTokenAudience: federationAudience, Vault: endpoint, Kubernetes: kube, Renderer: renderer,
		Authority: workloadobservation.VerifiedLaunchAuthority{Targets: controller, Plans: plans, Profiles: profiles}, Targets: controller,
		Fence: fence, Projection: projection, Audit: audit, AuditWebhook: cfg.Audit.WebhookName, PodCreator: cfg.Audit.PodCreator,
	})
	if err != nil {
		return nil, nil, err
	}
	return observer, closeAll, nil
}

func (cfg protectedWorkloadObservation) validate(installation, federationAudience string, endpoint vaultkv.Endpoint, budget time.Duration) error {
	if budget <= 0 || budget > vaultkv.MaxOperationTime || !jwsv1.ValidID(installation) ||
		!jwsv1.ValidID(cfg.WorkloadOwnerID) || !jwsv1.ValidID(cfg.TargetID) || !jwsv1.ValidID(cfg.ServiceAccountID) ||
		!jwsv1.ValidID(cfg.ClientID) || !cfg.Render.ReadOnlyRootFilesystem || cfg.Render.RuntimeClassName == "" ||
		endpoint.AuthMode != vaultkv.AuthProtectedOAuth || endpoint.Validate() != nil || !exactHTTPSOrigin(endpoint.Origin) {
		return errors.New("protected workload observation requires a pinned slot and protected runtime")
	}
	operands := []string{cfg.Controller.BearerFile, cfg.Kubernetes.TokenFile, cfg.Material.Kubernetes.ReadTokenFile}
	for i, operand := range operands {
		if !validMaterialPath(operand) || slices.Contains(operands[:i], operand) {
			return errors.New("protected workload observation requires separate Kubernetes and controller credential files")
		}
	}
	return cfg.validateMaterialPins(federationAudience, endpoint)
}

func (cfg protectedWorkloadObservation) validateMaterialPins(federationAudience string, endpoint vaultkv.Endpoint) error {
	kube, kubeErr := ioriclient.NormalizeOrigin(cfg.Kubernetes.Origin)
	materialKube, materialErr := ioriclient.NormalizeOrigin(cfg.Material.Kubernetes.Origin)
	materialVault, vaultErr := ioriclient.NormalizeOrigin(cfg.Material.VaultOrigin)
	address := cfg.Slot.AccountID + "/" + cfg.Slot.ApplicationID
	if kubeErr != nil || materialErr != nil || kube != materialKube || vaultErr != nil || materialVault != endpoint.Origin ||
		cfg.Material.VaultNamespace != endpoint.Namespace || cfg.Material.ClusterID != cfg.Slot.ClusterID ||
		cfg.Material.Issuer != federationAudience || cfg.Material.KeyID != cfg.ClientID ||
		cfg.Material.Subjects[address] != "service_account:"+cfg.ServiceAccountID || cfg.Material.ProtectedOwnerOrigin == "" {
		return errors.New("protected workload material must match the installed cluster, Vault, and federation subject")
	}
	return nil
}

func (cfg protectedWorkloadObservation) transports(budget time.Duration, reserved []string,
	identities []vaultRouteIdentity,
) (protectedWorkloadTransports, error) {
	var result protectedWorkloadTransports
	upstreams := []struct {
		owner ReadOwner
		dest  *ownerhttp.Config
	}{
		{cfg.Controller.Connection, &result.controller}, {cfg.PlanOwner, &result.plan}, {cfg.ProfileOwner, &result.profile},
		{cfg.FenceOwner, &result.fence}, {cfg.ProjectionOwner, &result.projection},
	}
	peers := slices.Clone(reserved)
	identities = slices.Clone(identities)
	if cfg.Controller.ControlPeerURI != "" {
		peers = append(peers, cfg.Controller.ControlPeerURI)
	}
	planOrigin, _ := ioriclient.NormalizeOrigin(cfg.PlanOwner.Origin)
	for _, upstream := range upstreams {
		origin, err := ioriclient.NormalizeOrigin(upstream.owner.Origin)
		if err != nil || origin != upstream.owner.Origin {
			return result, errors.New("protected workload observation requires exact owner HTTPS origins")
		}
		peer := upstream.owner.PeerURI
		if upstream.dest == &result.profile && peer == cfg.PlanOwner.PeerURI && origin == planOrigin {
			continue // The approved plan owner may serve two independently authenticated reads.
		}
		if slices.Contains(peers, peer) {
			return result, errors.New("protected workload observation requires separate upstream owner identities")
		}
		peers = append(peers, peer)
	}
	for _, upstream := range upstreams {
		transport, err := loadWorkloadOwnerTransport(upstream.owner, budget, peers...)
		if err != nil {
			return result, err
		}
		transport.MinTLSVersion = tls.VersionTLS13
		*upstream.dest = transport
		identities = append(identities, vaultRouteIdentity{&upstream.dest.ClientCertificate, x509.ExtKeyUsageClientAuth})
	}
	return result, separateVaultRouteIdentities(peers, identities)
}
