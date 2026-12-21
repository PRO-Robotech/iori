// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedimage"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloadeffectapi"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type workloadEffectConfiguration struct {
	Version                    int                               `json:"version"`
	InstallationID             string                            `json:"installationId"`
	OwnerID                    string                            `json:"ownerId"`
	TargetID                   string                            `json:"targetId"`
	Timeout                    Duration                          `json:"timeout"`
	Reader                     ControllerListener                `json:"reader"`
	Readers                    []effectreadback.WorkloadPlanPeer `json:"readers"`
	RetirementReaders          []effectreadback.WorkloadPlanPeer `json:"retirementReaders,omitempty"`
	InstalledDeploymentReaders []effectreadback.WorkloadPlanPeer `json:"installedDeploymentReaders,omitempty"`
	RetirementRuntimeOwner     *ReadOwner                        `json:"retirementRuntimeOwner,omitempty"`
	Control                    ControllerListener                `json:"control"`
	Controller                 effectController                  `json:"controller"`
	ControllerHomeAccountID    string                            `json:"controllerHomeAccountId,omitempty"`
	Slot                       effectSlot                        `json:"slot"`
	Kubernetes                 effectKubernetes                  `json:"kubernetes"`
	Render                     effectRendering                   `json:"render"`
	Rollout                    *effectRollout                    `json:"rollout,omitempty"`
	PlanOwner                  ReadOwner                         `json:"planOwner"`
	Registry                   registryOwnerUpstream             `json:"registry"`
	TrustedRegistry            *RegistryConfig                   `json:"trustedRegistry,omitempty"`
	ScopedObservation          *scopedEffectOwnerConfiguration   `json:"scopedObservation,omitempty"`
	ProjectionMetadata         *projectionMetadataEffectConfig   `json:"projectionMetadata,omitempty"`
	Proofs                     AssignmentProof                   `json:"proofs"`
	TransitionProofs           *AssignmentProof                  `json:"transitionProofs,omitempty"`
	Signer                     effectSigner                      `json:"signer"`
	TransitionSigner           *effectSigner                     `json:"transitionSigner,omitempty"`
	Database                   Database                          `json:"database"`
	WAL                        WALConfig                         `json:"wal"`

	initialCreationMarker string
	registryMaterials     []string
}

type effectRollout struct {
	TargetID          string    `json:"targetId"`
	RouteID           string    `json:"routeId"`
	RouteVersion      string    `json:"routeVersion"`
	PermitOwner       ReadOwner `json:"permitOwner"`
	SettlementPeerURI string    `json:"settlementPeerUri"`
}

type workloadEffectClients struct {
	targets              *controllertarget.Client
	controllerTransport  ownerhttp.Config
	plans                controllertarget.PlanReader
	runtime              *effectreadback.WorkloadRetirementRuntimeClient
	permits              *rolloutbridge.PermitClient
	wal                  *walauthority.Client
	kubernetesCredential kubeobserve.CredentialProvider
	beginUpdate          kubeobserve.BeginWorkloadUpdate
	bindRenderer         func(*deploymentrender.Renderer)
}

type effectController struct {
	ID              string    `json:"id"`
	ControlPeerURI  string    `json:"controlPeerUri"`
	Connection      ReadOwner `json:"connection"`
	PrivateAudience string    `json:"privateAudience"`
	BearerFile      string    `json:"bearerFile"`
}

type effectSlot struct {
	AccountID         string            `json:"accountId"`
	ProjectID         string            `json:"projectId"`
	ApplicationID     string            `json:"applicationId"`
	EnvironmentID     string            `json:"environmentId"`
	ComponentID       string            `json:"componentId"`
	ClusterID         string            `json:"clusterId"`
	NamespaceUID      string            `json:"namespaceUid"`
	ServiceAccountUID string            `json:"serviceAccountUid"`
	DeploymentName    string            `json:"deploymentName"`
	DeploymentUID     string            `json:"deploymentUid"`
	SelectorLabels    map[string]string `json:"selectorLabels"`
}

type effectKubernetes struct {
	Origin                  string `json:"origin"`
	CAFile                  string `json:"caFile"`
	TokenFile               string `json:"tokenFile"`
	RetirementReadTokenFile string `json:"retirementReadTokenFile,omitempty"`
}

type effectRendering struct {
	CarrierImage           string `json:"carrierImage"`
	VaultAgentImage        string `json:"vaultAgentImage"`
	VaultAddress           string `json:"vaultAddress"`
	VaultTLSSecret         string `json:"vaultTlsSecret,omitempty"`
	VaultTLSCAFile         string `json:"vaultTlsCaFile,omitempty"`
	RuntimeClassName       string `json:"runtimeClassName,omitempty"`
	ReadOnlyRootFilesystem bool   `json:"readOnlyRootFilesystem,omitempty"`
	DatabaseNetworkAccess  bool   `json:"databaseNetworkAccess,omitempty"`
	RunAsUser              int    `json:"runAsUser"`
	RunAsGroup             int    `json:"runAsGroup"`
}

type effectSigner struct {
	Issuer   string `json:"issuer"`
	KeyID    string `json:"keyId"`
	SeedFile string `json:"seedFile"`
}

// OpenWorkloadEffectOwner prepares the external executor and its two private
// listeners. The slot and journal are installed before starting this process.
func OpenWorkloadEffectOwner(ctx context.Context, path string) (*http.Server, *http.Server, func(), error) {
	return openWorkloadEffectOwner(ctx, path, nil)
}

// WorkloadEffectScopedObservation holds the installed metadata signing and
// central admission dependencies for scoped Effect reads. OwnerURI identifies
// the receipt signer. The caller owns the lifetime of Client.
type WorkloadEffectScopedObservation struct {
	OwnerURI string
	Callers  []scopedeffect.Caller
	Openings *workloadobservation.ObservationOpeningVerifier
	Signer   *workloadobservation.OwnerReceiptSigner
	Client   interface {
		scopedeffect.ClaimClient
		scopedeffect.ConfirmationClient
	}
}

// OpenWorkloadEffectOwnerWithScopedObservation explicitly adds the scoped
// Effect path to the existing mTLS reader and uses the same physical owner.
func OpenWorkloadEffectOwnerWithScopedObservation(ctx context.Context, path string, scoped WorkloadEffectScopedObservation) (*http.Server, *http.Server, func(), error) {
	if !ownerhttp.ValidPeerURI(scoped.OwnerURI) || len(scoped.Callers) == 0 ||
		scoped.Openings == nil || scoped.Signer == nil || scoped.Client == nil {
		return nil, nil, nil, scopedeffect.ErrConfig
	}
	return openWorkloadEffectOwner(ctx, path, &scoped)
}

func openWorkloadEffectOwner(ctx context.Context, path string, scoped *WorkloadEffectScopedObservation) (reader, control *http.Server, release func(), err error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, nil, errors.New("could not read trusted workload effect owner configuration")
	}
	defer clear(raw)
	var cfg workloadEffectConfiguration
	if err := decodeStrictJSON(raw, &cfg, "workload effect owner configuration"); err != nil {
		return nil, nil, nil, err
	}
	budget := cfg.Timeout.Value()
	if cfg.Version != 1 || budget <= 0 || budget > 15*time.Second || cfg.Reader.Address == cfg.Control.Address ||
		!validMaterialPath(cfg.Controller.BearerFile) || !validMaterialPath(cfg.Kubernetes.TokenFile) ||
		cfg.Controller.BearerFile == cfg.Kubernetes.TokenFile {
		return nil, nil, nil, errors.New("workload effect owner requires version 1, separate listeners and bounded credential and request profiles")
	}
	if len(cfg.RetirementReaders) != 0 {
		if cfg.Kubernetes.RetirementReadTokenFile == "" {
			return nil, nil, nil, errors.New("workload retirement readers require a separate read-only Kubernetes credential")
		}
		if cfg.RetirementRuntimeOwner == nil {
			return nil, nil, nil, errors.New("workload retirement readers require an independent runtime owner")
		}
	}
	key := cfg.workloadKey()
	managedRoute, err := cfg.rolloutScope(key)
	if err != nil {
		return nil, nil, nil, err
	}
	if managedRoute != nil && len(cfg.InstalledDeploymentReaders) != 0 {
		return nil, nil, nil, errors.New("installed Deployment command readers require an ordinary workload slot")
	}
	var callers []scopedeffect.Caller
	if scoped != nil {
		if cfg.ScopedObservation != nil {
			return nil, nil, nil, errors.New("scoped workload effect observation has two installed configurations")
		}
		callers = scoped.Callers
	} else if cfg.ScopedObservation != nil {
		callers, err = cfg.ScopedObservation.loadCallers()
		if err != nil {
			return nil, nil, nil, err
		}
	}
	var scopedPeers []string
	for _, caller := range callers {
		if caller.PeerURI == cfg.Controller.ControlPeerURI {
			return nil, nil, nil, errors.New("scoped workload effect readers and controller need separate identities")
		}
		scopedPeers = append(scopedPeers, caller.PeerURI)
	}
	reader, err = ownerListener(cfg.Reader, "workload fence reader", min(budget, 3*time.Second))
	if err != nil {
		return nil, nil, nil, err
	}
	control, err = ownerListener(cfg.Control, "workload command listener", budget)
	if err != nil {
		return nil, nil, nil, err
	}
	readBudget := min(budget, 3*time.Second)
	var metadataPeer scopedOwnerPeer
	var metadataTransport ownerhttp.Config
	if cfg.ProjectionMetadata != nil {
		metadataPeer, metadataTransport, err = cfg.loadProjectionMetadataEffectTransport(readBudget, scopedPeers)
		if err != nil {
			return nil, nil, nil, err
		}
		scopedPeers = append(scopedPeers, metadataPeer.uri, metadataTransport.ClientCertificate.Leaf.URIs[0].String())
	}
	clients, err := cfg.effectClients(readBudget, scopedPeers...)
	if err != nil {
		return nil, nil, nil, err
	}
	if cfg.ScopedObservation != nil {
		configured, err := cfg.loadScopedEffectObservation(key, clients.controllerTransport, callers,
			reader.TLSConfig.Certificates[0], control.TLSConfig.Certificates[0])
		if err != nil {
			_ = clients.targets.Close()
			return nil, nil, nil, err
		}
		scoped = &configured
	}
	var metadata *WorkloadEffectScopedObservation
	if cfg.ProjectionMetadata != nil {
		configured, err := cfg.loadProjectionMetadataEffect(key, metadataPeer, metadataTransport,
			[]tls.Certificate{reader.TLSConfig.Certificates[0], control.TLSConfig.Certificates[0], clients.controllerTransport.ClientCertificate}, scoped)
		if err != nil {
			_ = clients.targets.Close()
			return nil, nil, nil, err
		}
		metadata = &configured
	}
	owner, authority, release, err := cfg.openOwner(ctx, key, managedRoute, clients, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	var retirement *effectreadback.WorkloadRetirementReadConfig
	if clients.runtime != nil {
		retirement = &effectreadback.WorkloadRetirementReadConfig{Readers: cfg.RetirementReaders,
			ControllerID: cfg.Controller.ID, ComponentID: cfg.Slot.ComponentID, Runtime: clients.runtime}
	}
	var installed *effectreadback.InstalledDeploymentReadConfig
	if len(cfg.InstalledDeploymentReaders) != 0 {
		installed = &effectreadback.InstalledDeploymentReadConfig{Readers: cfg.InstalledDeploymentReaders,
			ControllerID: cfg.Controller.ID, ComponentID: cfg.Slot.ComponentID}
	}
	reader.Handler, err = effectreadback.NewWorkloadFenceOwnerWithReads(cfg.Readers, owner, readBudget, retirement, installed)
	if err == nil && managedRoute != nil {
		reader.Handler, err = cfg.rolloutReader(reader.Handler, *managedRoute, owner, readBudget)
	}
	if err == nil && scoped != nil {
		reader.Handler, err = cfg.scopedEffectReader(reader.Handler, owner, readBudget, *scoped)
	}
	if err == nil && metadata != nil {
		reader.Handler, err = cfg.projectionMetadataEffectReader(reader.Handler, owner, readBudget, metadataPeer, *metadata)
	}
	if err == nil {
		control.Handler, err = workloadeffectapi.New(workloadeffectapi.Config{
			ControllerID: cfg.Controller.ID, ComponentID: cfg.Slot.ComponentID, PeerURI: cfg.Controller.ControlPeerURI, Timeout: budget,
		}, owner, authority)
	}
	if err != nil {
		release()
		return nil, nil, nil, err
	}
	return reader, control, release, nil
}

func (cfg workloadEffectConfiguration) scopedEffectReader(reader http.Handler, owner *workloadfence.Owner,
	budget time.Duration, scoped WorkloadEffectScopedObservation) (http.Handler, error) {
	key := owner.Key()
	late, err := scopedeffect.NewLateObservationAuthority(scoped.Client, key, cfg.Controller.ID)
	if err != nil {
		return nil, err
	}
	physical, err := workloadfence.NewScopedObservationReader(owner, cfg.Controller.ID, late)
	if err != nil {
		return nil, err
	}
	handler, err := scopedeffect.NewHandler(scopedeffect.Config{
		Key: key, OwnerURI: scoped.OwnerURI, Callers: scoped.Callers, Reader: physical, Claims: scoped.Client,
		Openings: scoped.Openings, Signer: scoped.Signer, Timeout: budget,
	})
	if err != nil {
		return nil, err
	}
	return mountScopedEffectReader(reader, handler), nil
}

func mountScopedEffectReader(reader, scoped http.Handler) http.Handler {
	return mountEffectReaderPath(reader, scopedeffect.Path, scoped)
}

func mountEffectReaderPath(reader http.Handler, path string, scoped http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() == path {
			scoped.ServeHTTP(w, r)
			return
		}
		reader.ServeHTTP(w, r)
	})
}

func (cfg workloadEffectConfiguration) workloadKey() workloadfence.Key {
	slot := cfg.Slot
	return workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: cfg.OwnerID, TargetID: cfg.TargetID,
		Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}}
}

func (cfg workloadEffectConfiguration) rolloutScope(key workloadfence.Key) (*routeledger.Scope, error) {
	rollout := cfg.Rollout
	if rollout == nil {
		return nil, nil
	}
	scope := routeledger.Scope{InstallationID: key.InstallationID, Address: key.Address,
		TargetID: rollout.TargetID, RouteID: rollout.RouteID, RouteVersion: rollout.RouteVersion}
	if !scope.Valid() {
		return nil, errors.New("workload rollout requires an exact installed route scope")
	}
	return &scope, nil
}

func (cfg workloadEffectConfiguration) rolloutReader(reader http.Handler, scope routeledger.Scope,
	owner *workloadfence.Owner, budget time.Duration) (http.Handler, error) {
	settlement, err := rolloutbridge.NewSettlementHandler(rolloutbridge.HandlerConfig{Scope: scope, TargetID: cfg.TargetID,
		PeerURI: cfg.Rollout.SettlementPeerURI, Timeout: budget}, owner)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() == rolloutbridge.SettlementPath {
			settlement.ServeHTTP(w, r)
			return
		}
		reader.ServeHTTP(w, r)
	}), nil
}

func (cfg workloadEffectConfiguration) openOwner(ctx context.Context, key workloadfence.Key, managedRoute *routeledger.Scope,
	clients workloadEffectClients, initial *workloadfence.Pair) (*workloadfence.Owner, *controllertarget.Authority, func(), error) {
	closeSteps := []func(){func() { _ = clients.targets.Close() }}
	closed := func() {
		for i := len(closeSteps) - 1; i >= 0; i-- {
			closeSteps[i]()
		}
	}
	ready := false
	defer func() {
		if !ready {
			closed()
		}
	}()
	slot := cfg.Slot
	object := workloadfence.Object{ClusterID: slot.ClusterID, Namespace: slot.AccountID, NamespaceUID: slot.NamespaceUID,
		Name: slot.DeploymentName, UID: slot.DeploymentUID}
	proofs, err := cfg.signerTrust()
	if err != nil {
		return nil, nil, nil, err
	}
	budget := min(cfg.Timeout.Value(), 3*time.Second)
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, nil, nil, err
	}
	credential := clients.kubernetesCredential
	if credential == nil {
		credential = effectTokenFile(cfg.Kubernetes.TokenFile, true)
	}
	backend, err := kubeobserve.NewWorkloadFence(kubeobserve.WorkloadFenceConfig{
		Config: kubeobserve.Config{Origin: cfg.Kubernetes.Origin, RootCAs: roots, Namespace: object.Namespace,
			MatchLabels: slot.SelectorLabels, Credentials: credential, Timeout: budget},
		Object: object, CreationMarker: cfg.initialCreationMarker, SlotIdentity: &kubeobserve.WorkloadSlotIdentity{
			ServiceAccount: slot.ApplicationID, ServiceAccountUID: slot.ServiceAccountUID, SelectorLabels: slot.SelectorLabels},
		BeginUpdate: clients.beginUpdate,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	var effectBackend workloadfence.Backend = backend
	if readTokenFile := cfg.Kubernetes.RetirementReadTokenFile; readTokenFile != "" {
		if !validMaterialPath(readTokenFile) || readTokenFile == cfg.Kubernetes.TokenFile || readTokenFile == cfg.Controller.BearerFile {
			return nil, nil, nil, errors.New("workload retirement requires a separate read-only Kubernetes credential")
		}
		inventory, err := kubeobserve.New(kubeobserve.Config{Origin: cfg.Kubernetes.Origin, RootCAs: roots, Namespace: object.Namespace,
			MatchLabels: slot.SelectorLabels, Credentials: effectTokenFile(readTokenFile, true), Timeout: budget})
		if err != nil {
			return nil, nil, nil, err
		}
		effectBackend, err = kubeobserve.NewWorkloadRetirementBackend(backend, inventory)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	images, err := cfg.Registry.open(budget, cfg.registryMaterials...)
	if err != nil {
		return nil, nil, nil, err
	}
	closeSteps = append(closeSteps, images.Close)
	renderer, err := deploymentrender.New(cfg.rendererConfig(key, object, images, managedRoute))
	if err != nil {
		return nil, nil, nil, err
	}
	if clients.bindRenderer != nil {
		clients.bindRenderer(renderer)
	}
	transitionProofs, err := loadWorkloadTransitionProofs(cfg.InstallationID, cfg.Proofs, cfg.TransitionProofs)
	if err != nil {
		return nil, nil, nil, err
	}
	var trustedImages controllertarget.TrustedImageValidator
	if cfg.TrustedRegistry != nil {
		manifestConfig := Config{InstallationID: cfg.InstallationID, Platform: PlatformConfig{Registry: *cfg.TrustedRegistry}}
		registry, err := manifestConfig.LoadRegistry()
		if err != nil {
			return nil, nil, nil, err
		}
		closeSteps = append(closeSteps, registry.Close)
		trustedImages = trustedimage.New(registry)
	}
	authority, err := controllertarget.NewAuthority(controllertarget.AuthorityConfig{Key: key, Object: object,
		ControllerID: cfg.Controller.ID, ControllerHomeAccountID: cfg.ControllerHomeAccountID,
		ComponentID: slot.ComponentID, Targets: clients.targets, Plans: clients.plans,
		Renderer: renderer, ManagedRoute: managedRoute, Barrier: proofs.Verifier, TransitionBarrier: transitionProofs,
		TrustedImages: trustedImages})
	if err != nil {
		return nil, nil, nil, err
	}
	if initial != nil {
		if err := authority.AuthorizeGate(ctx, workloadfence.PrepareGate, key, *initial, cfg.Controller.ID); err != nil {
			return nil, nil, nil, err
		}
	}
	db, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, nil, err
	}
	wal := clients.wal
	if wal == nil {
		wal, err = cfg.WAL.load(cfg.InstallationID)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	startup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	journal, err := workloadfence.OpenPostgresStore(startup, db, wal)
	if err != nil {
		return nil, nil, nil, err
	}
	closeSteps = append(closeSteps, journal.Close)
	if initial != nil {
		// Binding the embedded owner admits an exact operation against a provisioned slot.
		if _, err := backend.Read(startup); err != nil {
			return nil, nil, nil, errors.New("workload Deployment slot identity could not be verified")
		}
	}
	var owner *workloadfence.Owner
	if managedRoute == nil {
		owner, err = workloadfence.NewOwner(key, object, journal, effectBackend, authority, proofs)
	} else {
		owner, err = workloadfence.NewRoutedOwner(key, object, journal, effectBackend, authority, proofs,
			workloadfence.RoutedSlotConfig{Scope: *managedRoute, ComponentID: slot.ComponentID, Permits: clients.permits})
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if initial != nil {
		if _, err := owner.Current(startup); err != nil {
			return nil, nil, nil, err
		}
		if err := authority.AuthorizeGate(startup, workloadfence.PrepareGate, key, *initial, cfg.Controller.ID); err != nil {
			return nil, nil, nil, err
		}
	}
	ready = true
	return owner, authority, closed, nil
}

func (cfg workloadEffectConfiguration) rendererConfig(key workloadfence.Key, object workloadfence.Object,
	images deploymentrender.ImageSource, route *routeledger.Scope,
) deploymentrender.Config {
	slot, render := cfg.Slot, cfg.Render
	return deploymentrender.Config{Key: key, Object: object, ComponentID: slot.ComponentID,
		ServiceAccountUID: slot.ServiceAccountUID, CarrierImage: render.CarrierImage, VaultAgentImage: render.VaultAgentImage,
		VaultAddress: render.VaultAddress, VaultTLSSecret: render.VaultTLSSecret, VaultTLSCAFile: render.VaultTLSCAFile,
		RuntimeClassName: render.RuntimeClassName, ReadOnlyRootFilesystem: render.ReadOnlyRootFilesystem,
		DatabaseNetworkAccess: render.DatabaseNetworkAccess,
		Labels:                slot.SelectorLabels, RunAsUser: int64(render.RunAsUser), RunAsGroup: int64(render.RunAsGroup),
		ImageSource: images, ManagedRoute: route}
}

func (cfg workloadEffectConfiguration) effectClients(budget time.Duration, scopedPeers ...string) (workloadEffectClients, error) {
	var clients workloadEffectClients
	var runtimePeer string
	if len(cfg.RetirementReaders) != 0 {
		if cfg.RetirementRuntimeOwner == nil {
			return clients, errors.New("workload retirement readers require an independent runtime owner")
		}
		runtimePeer = cfg.RetirementRuntimeOwner.PeerURI
	}
	controlPeer := cfg.Controller.ControlPeerURI
	if !ownerhttp.ValidPeerURI(controlPeer) {
		return clients, errors.New("workload controller control peer must have a pinned SPIFFE URI")
	}
	reserved := append([]string{controlPeer}, scopedPeers...)
	for _, reader := range cfg.InstalledDeploymentReaders {
		if slices.Contains(reserved, reader.PeerURI) || reader.PeerURI == cfg.Controller.Connection.PeerURI ||
			reader.PeerURI == cfg.PlanOwner.PeerURI || reader.PeerURI == cfg.WAL.Owner.PeerURI {
			return clients, errors.New("installed Deployment command readers require dedicated status identities")
		}
	}
	for _, peers := range [][]effectreadback.WorkloadPlanPeer{cfg.Readers, cfg.RetirementReaders, cfg.InstalledDeploymentReaders} {
		for _, reader := range peers {
			if reader.PeerURI == controlPeer {
				return clients, errors.New("workload effect readers and controller need separate identities")
			}
			reserved = append(reserved, reader.PeerURI)
		}
	}
	if rollout := cfg.Rollout; rollout != nil {
		reserved = append(reserved, cfg.Controller.Connection.PeerURI, cfg.PlanOwner.PeerURI, cfg.WAL.Owner.PeerURI)
		for _, peer := range []string{rollout.PermitOwner.PeerURI, rollout.SettlementPeerURI} {
			if !ownerhttp.ValidPeerURI(peer) || peer == runtimePeer || slices.Contains(reserved, peer) {
				return clients, errors.New("workload rollout requires separate pinned SPIFFE identities for permit and settlement")
			}
			reserved = append(reserved, peer)
		}
	}
	grpc, err := loadWorkloadOwnerTransport(cfg.Controller.Connection, budget, reserved...)
	if err != nil {
		return clients, err
	}
	reserved = append(reserved, grpc.ClientCertificate.Leaf.URIs[0].String())
	plan, err := loadWorkloadOwnerTransport(cfg.PlanOwner, budget, reserved...)
	if err != nil {
		return clients, err
	}
	clients.plans, err = effectreadback.NewWorkloadPlanClient(effectreadback.WorkloadPlanConfig{InstallationID: cfg.InstallationID,
		Target: store.FenceTarget{Kind: "workloads", TargetID: cfg.TargetID}, Owner: plan})
	if err != nil {
		return clients, err
	}
	reserved = append(reserved, plan.ClientCertificate.Leaf.URIs[0].String())
	if len(cfg.RetirementReaders) != 0 {
		owner := *cfg.RetirementRuntimeOwner
		upstreams := append(slices.Clone(reserved), plan.PeerURI, grpc.PeerURI, cfg.WAL.Owner.PeerURI)
		if slices.Contains(upstreams, owner.PeerURI) {
			return clients, errors.New("workload retirement runtime owner requires a separate peer identity")
		}
		transport, err := loadWorkloadOwnerTransport(owner, budget, append(upstreams, owner.PeerURI)...)
		if err != nil {
			return clients, err
		}
		clients.runtime, err = effectreadback.NewWorkloadRetirementRuntimeClient(transport)
		if err != nil {
			return clients, err
		}
		reserved = append(reserved, owner.PeerURI, transport.ClientCertificate.Leaf.URIs[0].String())
	}
	if rollout := cfg.Rollout; rollout != nil {
		wal, err := loadWorkloadOwnerTransport(cfg.WAL.Owner, cfg.WAL.Timeout.Value(), reserved...)
		if err != nil {
			return clients, err
		}
		clients.wal, err = walauthority.New(walauthority.Config{InstallationID: cfg.InstallationID, Profile: cfg.WAL.Profile, Origin: wal.Origin,
			PeerURI: wal.PeerURI, ClientCertificate: wal.ClientCertificate, RootCAs: wal.RootCAs, Timeout: wal.Timeout})
		if err != nil {
			return clients, err
		}
		reserved = append(reserved, wal.ClientCertificate.Leaf.URIs[0].String())
		permit, err := loadWorkloadOwnerTransport(rollout.PermitOwner, budget, reserved...)
		if err != nil {
			return clients, err
		}
		clients.permits, err = rolloutbridge.NewPermitClient(permit)
		if err != nil {
			return clients, err
		}
	}
	home := cfg.ControllerHomeAccountID
	if home == "" {
		home = cfg.Slot.AccountID
	}
	clients.targets, err = controllertarget.Open(controllertarget.Config{Origin: grpc.Origin, PeerURI: grpc.PeerURI, RootCAs: grpc.RootCAs,
		ClientCertificate: grpc.ClientCertificate, Timeout: budget, Credential: effectTokenFile(cfg.Controller.BearerFile, false),
		ControllerID: cfg.Controller.ID, AccountID: home, PrivateAudience: cfg.Controller.PrivateAudience})
	clients.controllerTransport = grpc
	return clients, err
}

func (cfg workloadEffectConfiguration) signerTrust() (workloadfence.BarrierTrust, error) {
	scope := FenceScope{Kind: "workloads", TargetID: cfg.TargetID, Mechanism: "fenced_at_owner"}
	verifier, signer, err := loadEffectProofTrust(cfg.Proofs, cfg.Signer, scope, "workload")
	if err != nil {
		return workloadfence.BarrierTrust{}, err
	}
	transition, err := loadTransitionEffectSigner(cfg.InstallationID, cfg.Proofs, cfg.Signer, cfg.TransitionSigner, scope,
		cfg.Controller.BearerFile, cfg.Kubernetes.TokenFile, cfg.Kubernetes.RetirementReadTokenFile, cfg.Registry.PasswordFile, cfg.Database.DSNFile)
	if err != nil {
		return workloadfence.BarrierTrust{}, err
	}
	return workloadfence.BarrierTrust{Verifier: verifier, Signer: signer, TransitionSigner: transition}, nil
}

func effectTokenFile(path string, kubernetes bool) func(context.Context) (string, error) {
	var readProjection func(string, int) ([]byte, error)
	if kubernetes {
		readProjection = readProjectedKubernetesToken
	}
	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		raw, err := readEffectTokenMaterial(path, readProjection)
		defer clear(raw)
		if err != nil {
			return "", errors.New("could not read the pinned effect owner credential")
		}
		return string(bytes.TrimSpace(raw)), nil
	}
}

func readEffectTokenMaterial(path string, readProjection func(string, int) ([]byte, error)) ([]byte, error) {
	const limit = 16 << 10
	raw, err := readMaterial(path, limit, true)
	if err != nil && readProjection != nil && validMaterialPath(path) {
		return readProjection(path, limit)
	}
	return raw, err
}
