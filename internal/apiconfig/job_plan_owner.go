// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

type protectedJobPlanOwnerConfiguration struct {
	OwnerID              string                        `json:"ownerId"`
	TargetID             string                        `json:"targetId"`
	KubernetesVersion    string                        `json:"kubernetesVersion"`
	ReaderURI            string                        `json:"readerUri"`
	PublisherURI         string                        `json:"publisherUri"`
	DeliveryReaderURIs   []string                      `json:"deliveryReaderUris,omitempty"`
	Slot                 protectedJobPlanSlot          `json:"slot"`
	Render               protectedJobPlanRendering     `json:"render"`
	Controller           effectController              `json:"controller"`
	Registry             registryOwnerUpstream         `json:"registry"`
	TrustedImageRegistry *RegistryConfig               `json:"trustedImageRegistry,omitempty"`
	Material             workloadPlanMaterialAuthority `json:"material"`
}

// The strict configuration decoder requires explicit JSON tags for each field.
type protectedJobPlanSlot struct {
	AccountID               string            `json:"accountId"`
	ProjectID               string            `json:"projectId"`
	ApplicationID           string            `json:"applicationId"`
	EnvironmentID           string            `json:"environmentId"`
	ClusterID               string            `json:"clusterId"`
	NamespaceUID            string            `json:"namespaceUid"`
	SelectorLabels          map[string]string `json:"selectorLabels"`
	ComponentID             string            `json:"componentId"`
	ServiceAccountUID       string            `json:"serviceAccountUid"`
	ControllerHomeAccountID string            `json:"controllerHomeAccountId,omitempty"`
}

type protectedJobPlanRendering struct {
	PodCreator       string `json:"podCreator"`
	PodCreatorUID    string `json:"podCreatorUid,omitempty"`
	CarrierImage     string `json:"carrierImage"`
	RuntimeClassName string `json:"runtimeClassName"`
	RunAsUser        int64  `json:"runAsUser"`
	RunAsGroup       int64  `json:"runAsGroup"`
}

func (cfg workloadPlanOwnerConfiguration) openProtectedJob(ctx context.Context, reader, publisher *http.Server) (_ func(), err error) {
	job := cfg.ProtectedJob
	budget := cfg.Timeout.Value()
	slot := job.Slot
	if job.KubernetesVersion != jobplatform.ProtectedJobTemplateKubernetesVersion ||
		!ownerhttp.ValidPeerURI(job.ReaderURI) || !ownerhttp.ValidPeerURI(job.PublisherURI) || job.ReaderURI == job.PublisherURI ||
		!validMaterialPath(job.Controller.BearerFile) || job.Controller.BearerFile == job.Material.Kubernetes.ReadTokenFile ||
		job.Material.ClusterID != slot.ClusterID || job.Material.ProtectedOwnerOrigin == "" {
		return nil, errors.New("protected Job plan owner requires a pinned runtime, separate identities and protected delivery material")
	}
	scope := jobledger.Scope{InstallationID: cfg.InstallationID, OwnerID: job.OwnerID, TargetID: job.TargetID,
		Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}}
	remotePeers := []string{job.ReaderURI, job.PublisherURI, cfg.WAL.Owner.PeerURI, job.Controller.Connection.PeerURI}
	remotePeers = append(remotePeers, job.DeliveryReaderURIs...)
	peers := slices.Clone(remotePeers)
	for _, listener := range []*http.Server{reader, publisher} {
		leaf := listener.TLSConfig.Certificates[0].Leaf
		if leaf == nil || len(leaf.URIs) != 1 {
			return nil, errors.New("protected Job plan owner listeners require exact SPIFFE server identities")
		}
		peers = append(peers, leaf.URIs[0].String())
	}
	for i, peer := range peers {
		if !ownerhttp.ValidPeerURI(peer) || slices.Contains(peers[:i], peer) {
			return nil, errors.New("protected Job plan owner requires distinct SPIFFE identities")
		}
	}
	transport, err := loadWorkloadOwnerTransport(job.Controller.Connection, budget, peers...)
	if err != nil {
		return nil, err
	}
	// The version check and material reader share the same pinned API origin.
	native, err := job.Material.Kubernetes.load(slot.ClusterID, budget)
	if err != nil {
		return nil, err
	}
	material, err := job.Material.load(cfg.InstallationID, budget)
	if err != nil {
		return nil, err
	}

	var closeSteps []func()
	cleanup := sync.OnceFunc(func() {
		for i := len(closeSteps) - 1; i >= 0; i-- {
			closeSteps[i]()
		}
	})
	defer func() {
		if err != nil {
			cleanup()
		}
	}()
	account, initialJob := slot.AccountID, ""
	if slot.ControllerHomeAccountID != "" {
		account, initialJob = slot.ControllerHomeAccountID, slot.ComponentID
	}
	targets, err := controllertarget.Open(controllertarget.Config{
		Origin: transport.Origin, PeerURI: transport.PeerURI, RootCAs: transport.RootCAs,
		ClientCertificate: transport.ClientCertificate, Timeout: budget, Credential: effectTokenFile(job.Controller.BearerFile, false),
		ControllerID: job.Controller.ID, AccountID: account, PrivateAudience: job.Controller.PrivateAudience,
	})
	if err != nil {
		return nil, err
	}
	closeSteps = append(closeSteps, func() { _ = targets.Close() })
	trustedImages, closeTrustedImages, err := loadJobTrustedImages(job.TrustedImageRegistry, cfg.InstallationID, scope.Address,
		budget, peers, job.Controller.Connection.TLS, cfg.WAL.Owner.TLS)
	if err != nil {
		return nil, err
	}
	closeSteps = append(closeSteps, closeTrustedImages)
	definitions, err := controllertarget.NewJobAuthority(controllertarget.JobAuthorityConfig{
		Scope: scope, ControllerID: job.Controller.ID, ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID, Targets: targets,
		ControllerHomeAccountID: slot.ControllerHomeAccountID, InitialJobComponent: initialJob, TrustedImages: trustedImages,
	})
	if err != nil {
		return nil, err
	}
	images, err := job.Registry.open(budget)
	if err != nil {
		return nil, err
	}
	closeSteps = append(closeSteps, images.Close)
	render := job.Render
	renderer, err := deploymentrender.NewJobRenderer(deploymentrender.JobRendererConfig{
		Scope: scope, ControllerID: job.Controller.ID, ComponentID: slot.ComponentID, ClusterID: slot.ClusterID,
		NamespaceUID: slot.NamespaceUID, ServiceAccountUID: slot.ServiceAccountUID, PodCreator: render.PodCreator,
		PodCreatorUID: render.PodCreatorUID, CarrierImage: render.CarrierImage, RuntimeClassName: render.RuntimeClassName,
		Labels: slot.SelectorLabels, RunAsUser: render.RunAsUser, RunAsGroup: render.RunAsGroup, ImageSource: images,
	})
	if err != nil {
		return nil, err
	}
	db, err := cfg.Database.Load()
	if err != nil {
		return nil, err
	}
	peers = append(peers, transport.ClientCertificate.Leaf.URIs[0].String())
	walTLS, err := loadWorkloadOwnerTransport(cfg.WAL.Owner, cfg.WAL.Timeout.Value(), peers...)
	if err != nil {
		return nil, err
	}
	if err := separateVaultRouteIdentities(remotePeers, []vaultRouteIdentity{
		{&reader.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&publisher.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&transport.ClientCertificate, x509.ExtKeyUsageClientAuth},
		{&walTLS.ClientCertificate, x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, err
	}
	wal, err := walauthority.New(walauthority.Config{InstallationID: cfg.InstallationID, Profile: cfg.WAL.Profile, Origin: walTLS.Origin,
		PeerURI: walTLS.PeerURI, ClientCertificate: walTLS.ClientCertificate, RootCAs: walTLS.RootCAs, Timeout: walTLS.Timeout})
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	plans, err := workloadplans.OpenJobPostgresStore(startup, db, wal)
	if err != nil {
		return nil, err
	}
	closeSteps = append(closeSteps, plans.Close)
	observations, stopObserving := startJobInstallationController(ctx, jobPlanVersionVerifier(native, job.KubernetesVersion), nil, nil)
	closeSteps = append(closeSteps, stopObserving)
	reader.Handler, publisher.Handler, err = jobplatform.NewProtectedPlanOwner(jobplatform.ProtectedPlanOwnerConfig{
		Scope: scope, ControllerID: job.Controller.ID, ComponentID: slot.ComponentID, ReaderURI: job.ReaderURI,
		PublisherURI: job.PublisherURI, KubernetesVersion: job.KubernetesVersion,
		VerifyKubernetesVersion: observations.version, Timeout: budget, Definitions: definitions,
		Material: material, Renderer: renderer, Plans: plans, DeliveryReaderURIs: job.DeliveryReaderURIs, TrustedAdmission: definitions,
	})
	if err != nil {
		return nil, err
	}
	reader.TLSConfig.MinVersion, publisher.TLSConfig.MinVersion = tls.VersionTLS13, tls.VersionTLS13
	return cleanup, nil
}

func jobPlanVersionVerifier(reader *kubeobserve.ProfileIdentityReader, expected string) func(context.Context) error {
	return func(ctx context.Context) error {
		err := reader.VerifyServerVersion(ctx, expected)
		if errors.Is(err, kubeobserve.ErrProfileIdentityMismatch) {
			return jobledger.ErrDenied
		}
		return err
	}
}
