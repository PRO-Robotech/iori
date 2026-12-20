// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"errors"
	"math"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

type nativeWorkloadSamplerConfig struct {
	Version              int                       `json:"version"`
	InstallationID       string                    `json:"installationId"`
	WorkloadOwnerID      string                    `json:"workloadOwnerId"`
	SlotTargetID         string                    `json:"slotTargetId"`
	EvidenceTargetID     string                    `json:"evidenceTargetId"`
	Timeout              Duration                  `json:"timeout"`
	Slot                 effectSlot                `json:"slot"`
	Render               effectRendering           `json:"render"`
	Kubernetes           samplerKubernetes         `json:"kubernetes"`
	PodResourceVersions  string                    `json:"podResourceVersions,omitempty"`
	Registry             registryOwnerUpstream     `json:"registry"`
	Controller           effectController          `json:"controller"`
	PlanOwner            ReadOwner                 `json:"planOwner"`
	ProfileAuthority     workloadProfileAuthority  `json:"profileAuthority"`
	Publisher            ReadOwner                 `json:"publisher"`
	Runtime              nativeWorkloadRuntime     `json:"runtime"`
	Audit                nativeWorkloadAudit       `json:"audit"`
	ManagedRoute         *nativeWorkloadRoute      `json:"managedRoute,omitempty"`
	OrdinaryCommandOwner *ReadOwner                `json:"ordinaryCommandOwner,omitempty"`
	Listener             *workloadReadbackListener `json:"listener,omitempty"`
}

type nativeWorkloadRuntime struct {
	Socket         string            `json:"socket"`
	NodeName       string            `json:"nodeName"`
	PeerUID        *int              `json:"peerUid"`
	ScopeFile      string            `json:"scopeFile"`
	BirthOwner     ReadOwner         `json:"birthOwner"`
	LauncherSHA256 string            `json:"launcherSha256"`
	Applications   map[string]string `json:"applications"`
}

type nativeWorkloadAudit struct {
	Path        string `json:"path"`
	WebhookName string `json:"webhookName"`
	PodCreator  string `json:"podCreator"`
}

type nativeWorkloadRoute struct {
	TargetID     string `json:"targetId"`
	RouteID      string `json:"routeId"`
	RouteVersion string `json:"routeVersion"`
}

type nativeWorkloadTransports struct {
	controller, plan, profile, projection, birth, publisher, installed ownerhttp.Config
}

const nativeEtcdMonotonicPodVersions = "native-etcd-monotonic"

var nativeExecutableHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// OpenNativeWorkloadSampler loads the external observation process for a fixed
// Deployment and one guarded node. Network calls begin during sampling.
func OpenNativeWorkloadSampler(path string) (*workloadobservation.SnapshotSampler, *effectreadback.WorkloadPublishClient, func(), error) {
	cfg, err := loadNativeWorkloadSamplerConfig(path)
	if err != nil {
		return nil, nil, nil, err
	}
	return cfg.open()
}

// OpenNativeWorkloadSamplerServer installs the protected coordination endpoint
// for one routed or ordinary native observation process.
func OpenNativeWorkloadSamplerServer(path string) (*http.Server, func(), error) {
	cfg, err := loadNativeWorkloadSamplerConfig(path)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Listener == nil || (cfg.ManagedRoute == nil && cfg.OrdinaryCommandOwner == nil) {
		return nil, nil, errors.New("native workload sampler server requires a listener and a route or ordinary command owner")
	}
	budget := cfg.Timeout.Value()
	server, err := ownerListener(cfg.Listener.Listen, "native workload sampler", budget)
	if err != nil {
		return nil, nil, err
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	leaf := server.TLSConfig.Certificates[0].Leaf
	callerURI := cfg.Listener.CallerURI
	if leaf == nil || len(leaf.URIs) != 1 || !ownerhttp.ValidPeerURI(callerURI) ||
		!ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) || leaf.URIs[0].String() == callerURI {
		return nil, nil, errors.New("native workload sampler requires distinct exact listener and caller identities")
	}
	sampler, publisher, release, err := cfg.open(callerURI, leaf.URIs[0].String())
	if err != nil {
		return nil, nil, err
	}
	if cfg.OrdinaryCommandOwner != nil {
		pin := rolloutbridge.OrdinarySamplePin{InstallationID: sampler.Key.InstallationID, Address: sampler.Key.Address,
			TargetID: sampler.EvidenceTarget, ComponentID: sampler.ComponentID}
		server.Handler, err = rolloutbridge.NewOrdinarySampleHandler(pin, callerURI, budget, sampler, publisher)
	} else {
		binding := rolloutbridge.NativeSampleScope{Route: *cfg.routeScope(sampler.Key), SlotTargetID: sampler.Key.TargetID,
			EvidenceTargetID: sampler.EvidenceTarget, ComponentID: sampler.ComponentID, ControllerID: cfg.Controller.ID}
		server.Handler, err = rolloutbridge.NewNativeSampleHandler(binding, callerURI, budget, sampler, publisher)
	}
	if err != nil {
		release()
		return nil, nil, err
	}
	return server, release, nil
}

func loadNativeWorkloadSamplerConfig(path string) (nativeWorkloadSamplerConfig, error) {
	var cfg nativeWorkloadSamplerConfig
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return cfg, errors.New("could not read trusted native workload sampler configuration")
	}
	defer clear(raw)
	if err := decodeStrictJSON(raw, &cfg, "native workload sampler configuration"); err != nil {
		return cfg, err
	}
	return cfg, cfg.validate(cfg.Timeout.Value())
}

func (cfg nativeWorkloadSamplerConfig) open(reserved ...string) (sampler *workloadobservation.SnapshotSampler,
	publisher *effectreadback.WorkloadPublishClient, release func(), err error,
) {
	budget := cfg.Timeout.Value()
	transports, err := cfg.loadTransports(budget, reserved...)
	if err != nil {
		return nil, nil, nil, err
	}

	var closeSteps []func()
	closeAll := sync.OnceFunc(func() {
		for i := len(closeSteps) - 1; i >= 0; i-- {
			closeSteps[i]()
		}
	})
	defer func() {
		if err != nil {
			closeAll()
		}
	}()

	slot := cfg.Slot
	key := workloadfence.Key{InstallationID: cfg.InstallationID, OwnerID: cfg.WorkloadOwnerID, TargetID: cfg.SlotTargetID,
		Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}}
	images, err := cfg.Registry.open(budget)
	if err != nil {
		return nil, nil, nil, err
	}
	closeSteps = append(closeSteps, images.Close)
	renderer, err := cfg.renderer(key, images)
	if err != nil {
		return nil, nil, nil, err
	}
	controller, err := controllertarget.Open(controllertarget.Config{
		Origin: transports.controller.Origin, PeerURI: transports.controller.PeerURI,
		RootCAs: transports.controller.RootCAs, ClientCertificate: transports.controller.ClientCertificate,
		Timeout: budget, Credential: effectTokenFile(cfg.Controller.BearerFile, false), ControllerID: cfg.Controller.ID,
		AccountID: slot.AccountID, PrivateAudience: cfg.Controller.PrivateAudience,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	closeSteps = append(closeSteps, func() { _ = controller.Close() })
	plans, err := effectreadback.NewWorkloadPlanClient(effectreadback.WorkloadPlanConfig{
		InstallationID: cfg.InstallationID, Target: store.FenceTarget{Kind: "workloads", TargetID: cfg.SlotTargetID}, Owner: transports.plan,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	profiles, closeProfiles, err := cfg.ProfileAuthority.loadWithTransport(cfg.InstallationID, budget, transports.profile, transports.projection)
	if err != nil {
		return nil, nil, nil, err
	}
	closeSteps = append(closeSteps, closeProfiles)
	publish := transports.publisher
	publisher, err = effectreadback.NewWorkloadPublishClient(effectreadback.WorkloadPublishClientConfig{
		InstallationID: cfg.InstallationID, Origin: publish.Origin, PeerURI: publish.PeerURI, RootCAs: publish.RootCAs,
		ClientCertificate: publish.ClientCertificate, Timeout: budget, MinTLSVersion: publish.MinTLSVersion,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	sampler = &workloadobservation.SnapshotSampler{
		Key: key, ComponentID: slot.ComponentID, EvidenceTarget: cfg.EvidenceTargetID, Renderer: renderer,
		Authority:                    workloadobservation.VerifiedLaunchAuthority{Targets: controller, Plans: plans, Profiles: profiles},
		ProvePodCollectionContinuity: cfg.PodResourceVersions == nativeEtcdMonotonicPodVersions,
	}
	if cfg.OrdinaryCommandOwner != nil {
		ordinary, err := cfg.openOrdinaryDeployment(budget, transports.installed, key)
		if err != nil {
			return nil, nil, nil, err
		}
		sampler.OrdinaryDeployment = ordinary
		closeSteps = append(closeSteps, ordinary.Kubernetes.CloseIdleConnections)
		return sampler, publisher, closeAll, nil
	}
	if !cfg.Runtime.validApplicationPins(images.Host()) {
		return nil, nil, nil, errors.New("native workload sampler needs executable pins for direct platform manifests at its registry")
	}
	list, pods, err := cfg.kubernetesReaders(budget)
	if err != nil {
		return nil, nil, nil, err
	}
	audit, err := workloadobservation.NewMetadataAuditFile(cfg.Audit.Path, cfg.Audit.WebhookName, slot.AccountID, cfg.Audit.PodCreator)
	if err != nil {
		return nil, nil, nil, err
	}
	node, err := cfg.openRuntime(transports.birth, budget)
	if err != nil {
		return nil, nil, nil, err
	}
	closeSteps = append(closeSteps, func() { _ = node.Close() })
	sampler.Kubernetes, sampler.Pods, sampler.Audit = list, pods, audit
	sampler.AuditWebhook, sampler.PodCreator = cfg.Audit.WebhookName, cfg.Audit.PodCreator
	sampler.Nodes = map[string]workloadobservation.NodeLaunch{cfg.Runtime.NodeName: {
		Reader: node, LauncherSHA256: cfg.Runtime.LauncherSHA256, Applications: cfg.Runtime.Applications,
	}}
	return sampler, publisher, closeAll, nil
}

func (cfg nativeWorkloadSamplerConfig) validate(budget time.Duration) error {
	if cfg.Version != 1 || budget <= 0 || budget > 3*time.Second {
		return errors.New("native workload sampler requires version 1 and a timeout up to 3s")
	}
	if cfg.PodResourceVersions != "" && cfg.PodResourceVersions != nativeEtcdMonotonicPodVersions {
		return errors.New("native workload sampler podResourceVersions must be empty or native-etcd-monotonic")
	}
	if !jwsv1.ValidID(cfg.EvidenceTargetID) || !jwsv1.ValidEnvironmentID(cfg.Slot.EnvironmentID) ||
		!validMaterialPath(cfg.Controller.BearerFile) || !validMaterialPath(cfg.Kubernetes.TokenFile) ||
		cfg.Controller.BearerFile == cfg.Kubernetes.TokenFile || cfg.Controller.BearerFile == cfg.ProfileAuthority.Kubernetes.ReadTokenFile {
		return errors.New("native workload sampler requires an exact evidence and Environment scope and separate controller and Kubernetes credentials")
	}
	if !cfg.Render.ReadOnlyRootFilesystem || (cfg.OrdinaryCommandOwner == nil && cfg.Render.RuntimeClassName == "") {
		return errors.New("native workload sampler requires a read-only root filesystem and a protected runtime class")
	}
	clusterOrigin, clusterErr := ioriclient.NormalizeOrigin(cfg.Kubernetes.Origin)
	profileOrigin, profileErr := ioriclient.NormalizeOrigin(cfg.ProfileAuthority.Kubernetes.Origin)
	if clusterErr != nil || profileErr != nil || clusterOrigin != profileOrigin ||
		cfg.ProfileAuthority.TargetID != cfg.SlotTargetID || cfg.ProfileAuthority.ClusterID != cfg.Slot.ClusterID {
		return errors.New("native workload profile authority must match the installed workload slot and Kubernetes API")
	}
	if cfg.ProfileAuthority.DirectProjection != nil {
		if cfg.ProfileAuthority.Vault != nil || cfg.Render.VaultAddress != "" || cfg.Render.VaultAgentImage != "" {
			return errors.New("native direct workload profile requires direct rendering")
		}
	} else {
		if cfg.ProfileAuthority.Vault == nil {
			return errors.New("native workload sampler requires a profile verification mode")
		}
		vaultOrigin, renderErr := ioriclient.NormalizeOrigin(cfg.Render.VaultAddress)
		profileVaultOrigin, vaultErr := ioriclient.NormalizeOrigin(cfg.ProfileAuthority.Vault.Origin)
		if renderErr != nil || vaultErr != nil || vaultOrigin != profileVaultOrigin || cfg.ProfileAuthority.Vault.Namespace != "" {
			return errors.New("native workload profile authority must match the rendered Vault origin and root namespace")
		}
	}
	if cfg.OrdinaryCommandOwner != nil {
		if cfg.ManagedRoute != nil || cfg.Audit != (nativeWorkloadAudit{}) || cfg.Runtime.Socket != "" ||
			cfg.Runtime.NodeName != "" || cfg.Runtime.PeerUID != nil || cfg.Runtime.ScopeFile != "" ||
			cfg.Runtime.BirthOwner != (ReadOwner{}) || cfg.Runtime.LauncherSHA256 != "" || len(cfg.Runtime.Applications) != 0 {
			return errors.New("ordinary workload sampling requires its command reader and a route-free Kubernetes profile")
		}
		return nil
	}
	if cfg.Runtime.PeerUID == nil || uint64(*cfg.Runtime.PeerUID) > math.MaxUint32 ||
		!validMaterialPath(cfg.Runtime.ScopeFile) || !nativeExecutableHash.MatchString(cfg.Runtime.LauncherSHA256) {
		return errors.New("native workload sampler requires an explicit runtime peer UID, a protected scope file and a launcher SHA-256 pin")
	}
	return nil
}

func (cfg nativeWorkloadSamplerConfig) loadTransports(budget time.Duration, reserved ...string) (nativeWorkloadTransports, error) {
	var result nativeWorkloadTransports
	type upstream struct {
		owner  ReadOwner
		config *ownerhttp.Config
	}
	upstreams := []upstream{
		{cfg.Controller.Connection, &result.controller},
		{cfg.PlanOwner, &result.plan},
		{cfg.ProfileAuthority.PlanOwner, &result.profile},
		{cfg.Publisher, &result.publisher},
	}
	if cfg.OrdinaryCommandOwner == nil {
		upstreams = append(upstreams, upstream{cfg.Runtime.BirthOwner, &result.birth})
	} else {
		upstreams = append(upstreams, upstream{*cfg.OrdinaryCommandOwner, &result.installed})
	}
	if cfg.ProfileAuthority.DirectProjection != nil {
		upstreams = append(upstreams, upstream{cfg.ProfileAuthority.DirectProjection.Owner, &result.projection})
	}
	publishOrigin, err := ioriclient.NormalizeOrigin(cfg.Publisher.Origin)
	if err != nil {
		return nativeWorkloadTransports{}, err
	}
	if peer := cfg.Controller.ControlPeerURI; peer != "" {
		if !ownerhttp.ValidPeerURI(peer) || slices.Contains(reserved, peer) {
			return nativeWorkloadTransports{}, errors.New("native workload sampler requires a distinct exact controller control peer URI when set")
		}
		reserved = append(reserved, peer)
	}
	for _, upstream := range upstreams {
		origin, err := ioriclient.NormalizeOrigin(upstream.owner.Origin)
		if err != nil {
			return nativeWorkloadTransports{}, err
		}
		if upstream.config != &result.publisher && origin == publishOrigin {
			return nativeWorkloadTransports{}, errors.New("native workload sampler requires a separate publication endpoint")
		}
		peer := upstream.owner.PeerURI
		if upstream.config == &result.profile && peer == cfg.PlanOwner.PeerURI {
			// The same plan owner can serve both independently authenticated reads.
			continue
		}
		if slices.Contains(reserved, peer) {
			return nativeWorkloadTransports{}, errors.New("native workload sampler requires separate upstream server identities")
		}
		reserved = append(reserved, peer)
	}
	for _, upstream := range upstreams {
		config, err := loadWorkloadOwnerTransport(upstream.owner, budget, reserved...)
		if err != nil {
			return nativeWorkloadTransports{}, err
		}
		config.MinTLSVersion = tls.VersionTLS13
		*upstream.config = config
		reserved = append(reserved, config.ClientCertificate.Leaf.URIs[0].String())
	}
	return result, nil
}

func (cfg nativeWorkloadSamplerConfig) routeScope(key workloadfence.Key) *routeledger.Scope {
	if cfg.ManagedRoute == nil {
		return nil
	}
	installed := cfg.ManagedRoute
	return &routeledger.Scope{InstallationID: key.InstallationID, Address: key.Address,
		TargetID: installed.TargetID, RouteID: installed.RouteID, RouteVersion: installed.RouteVersion}
}

func (cfg nativeWorkloadSamplerConfig) renderer(key workloadfence.Key, images deploymentrender.ImageSource) (*deploymentrender.Renderer, error) {
	slot, render := cfg.Slot, cfg.Render
	return deploymentrender.New(deploymentrender.Config{
		Key: key, ComponentID: slot.ComponentID, ServiceAccountUID: slot.ServiceAccountUID,
		Object: workloadfence.Object{ClusterID: slot.ClusterID, Namespace: slot.AccountID, NamespaceUID: slot.NamespaceUID,
			Name: slot.DeploymentName, UID: slot.DeploymentUID},
		CarrierImage: render.CarrierImage, VaultAgentImage: render.VaultAgentImage, VaultAddress: render.VaultAddress,
		VaultTLSSecret: render.VaultTLSSecret, VaultTLSCAFile: render.VaultTLSCAFile,
		RuntimeClassName: render.RuntimeClassName, ReadOnlyRootFilesystem: render.ReadOnlyRootFilesystem,
		DatabaseNetworkAccess: render.DatabaseNetworkAccess,
		Labels:                slot.SelectorLabels, RunAsUser: int64(render.RunAsUser), RunAsGroup: int64(render.RunAsGroup),
		ImageSource: images, ManagedRoute: cfg.routeScope(key),
	})
}

func (cfg nativeWorkloadSamplerConfig) deploymentProvenance(budget time.Duration) (kubeobserve.PodProvenanceConfig, error) {
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return kubeobserve.PodProvenanceConfig{}, err
	}
	slot := cfg.Slot
	return kubeobserve.PodProvenanceConfig{
		Config: kubeobserve.Config{Origin: cfg.Kubernetes.Origin, RootCAs: roots, Namespace: slot.AccountID,
			MatchLabels: slot.SelectorLabels, Credentials: effectTokenFile(cfg.Kubernetes.TokenFile, true), Timeout: budget},
		NamespaceUID: kubeobserve.UID(slot.NamespaceUID),
		Deployment: &kubeobserve.DeploymentProvenancePin{Name: slot.DeploymentName, UID: kubeobserve.UID(slot.DeploymentUID),
			ServiceAccountName: slot.ApplicationID, ServiceAccountUID: kubeobserve.UID(slot.ServiceAccountUID)},
	}, nil
}

func (cfg nativeWorkloadSamplerConfig) kubernetesReaders(budget time.Duration) (*kubeobserve.Reader, *kubeobserve.PodProvenanceReader, error) {
	provenance, err := cfg.deploymentProvenance(budget)
	if err != nil {
		return nil, nil, err
	}
	pods, err := kubeobserve.NewPodProvenanceReader(provenance)
	if err != nil {
		return nil, nil, err
	}
	list, err := kubeobserve.New(provenance.Config)
	if err != nil {
		return nil, nil, err
	}
	return list, pods, nil
}

func (cfg nativeWorkloadSamplerConfig) openOrdinaryDeployment(budget time.Duration, upstream ownerhttp.Config,
	key workloadfence.Key,
) (*workloadobservation.OrdinaryDeploymentObservation, error) {
	command, err := effectreadback.NewWorkloadFenceClient(effectreadback.WorkloadPlanConfig{
		InstallationID: key.InstallationID, Target: store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}, Owner: upstream,
	})
	if err != nil {
		return nil, err
	}
	provenance, err := cfg.deploymentProvenance(budget)
	if err != nil {
		return nil, err
	}
	slot := cfg.Slot
	reader, err := kubeobserve.NewRoutedDeploymentReader(kubeobserve.RoutedDeploymentConfig{
		ClusterID: slot.ClusterID, ContainerName: "app", PodProvenanceConfig: provenance,
	})
	if err != nil {
		return nil, err
	}
	return &workloadobservation.OrdinaryDeploymentObservation{
		Kubernetes: reader, Command: command, ControllerIdentity: cfg.Controller.ID,
		Object: workloadfence.Object{ClusterID: slot.ClusterID, Namespace: slot.AccountID, NamespaceUID: slot.NamespaceUID,
			Name: slot.DeploymentName, UID: slot.DeploymentUID},
	}, nil
}

func (cfg nativeWorkloadSamplerConfig) openRuntime(birth ownerhttp.Config, budget time.Duration) (*kubeobserve.RuntimeManifestReader, error) {
	runtime := cfg.Runtime
	raw, err := trustedfile.Read(runtime.ScopeFile, 4<<10, true)
	if err != nil {
		return nil, errors.New("could not read protected runtime guard scope file")
	}
	defer clear(raw)
	var scope kubeobserve.ManifestBirthScope
	if err := decodeStrictJSON(raw, &scope, "runtime guard scope file"); err != nil {
		return nil, err
	}
	if scope.InstallationID != cfg.InstallationID || scope.ClusterID != cfg.Slot.ClusterID {
		return nil, errors.New("runtime guard scope must match the native workload sampler installation and cluster")
	}
	return kubeobserve.NewRuntimeManifestReader(kubeobserve.RuntimeManifestConfig{
		RuntimeConfig: kubeobserve.RuntimeConfig{Socket: runtime.Socket, NodeName: runtime.NodeName, PeerUID: uint32(*runtime.PeerUID), Timeout: budget},
		Scope:         scope, BirthOwner: birth, ObserveExec: true,
	})
}

func (runtime nativeWorkloadRuntime) validApplicationPins(registry string) bool {
	if len(runtime.Applications) == 0 {
		return false
	}
	for directReference, hash := range runtime.Applications {
		image, err := spec.ParseImage(directReference)
		if err != nil || image.Registry != registry || !nativeExecutableHash.MatchString(hash) {
			return false
		}
	}
	return true
}
