// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jobadmission"
	"github.com/PRO-Robotech/iori/internal/jobeffectapi"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type jobEffectConfiguration struct {
	Version              int                  `json:"version"`
	InstallationID       string               `json:"installationId"`
	OwnerID              string               `json:"ownerId"`
	TargetID             string               `json:"targetId"`
	Timeout              Duration             `json:"timeout"`
	Control              ControllerListener   `json:"control"`
	Reader               jobOwnerListener     `json:"reader"`
	ActiveRunPeers       []string             `json:"activeRunPeers,omitempty"`
	PodRegistration      *jobPodRegistration  `json:"podRegistration,omitempty"`
	Webhook              *jobAdmissionProfile `json:"webhook,omitempty"`
	Controller           effectController     `json:"controller"`
	Slot                 jobOwnerSlot         `json:"slot"`
	Kubernetes           jobOwnerKubernetes   `json:"kubernetes"`
	Authority            jobAuthorityProfile  `json:"authority"`
	PlanAuthority        *ReadOwner           `json:"planAuthority,omitempty"`
	Proofs               AssignmentProof      `json:"proofs"`
	Signer               effectSigner         `json:"signer"`
	TransitionSigner     *effectSigner        `json:"transitionSigner,omitempty"`
	TransitionProofs     *AssignmentProof     `json:"transitionProofs,omitempty"`
	TrustedImageRegistry *RegistryConfig      `json:"trustedImageRegistry,omitempty"`
	Database             Database             `json:"database"`
	WAL                  WALConfig            `json:"wal"`
}

type jobPodRegistration struct {
	PeerURI                string `json:"peerUri"`
	ActivationID           string `json:"activationId"`
	AdmissionProfileDigest string `json:"admissionProfileDigest"`
}

type jobAdmissionProfile struct {
	Address         string                  `json:"address"`
	CertificateFile string                  `json:"certificateFile"`
	KeyFile         string                  `json:"keyFile"`
	ClientCAFile    string                  `json:"clientCAFile"`
	PeerURI         string                  `json:"peerUri"`
	Writer          jobadmission.Identity   `json:"writer"`
	StatusWriter    jobadmission.Identity   `json:"statusWriter"`
	PlanAuthorities []jobAdmissionPlanRoute `json:"planAuthorities,omitempty"`
}

func (cfg jobAdmissionProfile) listener() jobOwnerListener {
	return jobOwnerListener{Address: cfg.Address, CertificateFile: cfg.CertificateFile, KeyFile: cfg.KeyFile,
		ClientCAFile: cfg.ClientCAFile, PeerURI: cfg.PeerURI}
}

type jobOwnerSlot struct {
	AccountID               string            `json:"accountId"`
	ProjectID               string            `json:"projectId"`
	ApplicationID           string            `json:"applicationId"`
	EnvironmentID           string            `json:"environmentId"`
	ClusterID               string            `json:"clusterId"`
	NamespaceUID            string            `json:"namespaceUid"`
	SelectorLabels          map[string]string `json:"selectorLabels"`
	ControllerHomeAccountID string            `json:"controllerHomeAccountId,omitempty"`
	InitialJobComponent     string            `json:"initialJobComponent,omitempty"`
}

type jobOwnerKubernetes struct {
	Origin        string `json:"origin"`
	CAFile        string `json:"caFile"`
	TokenFile     string `json:"tokenFile"`
	ReadTokenFile string `json:"readTokenFile"`
	SentinelImage string `json:"sentinelImage"`
}

type jobAuthorityProfile struct {
	Origin          string `json:"origin"`
	Path            string `json:"path"`
	PeerURI         string `json:"peerUri"`
	TLS             MTLS   `json:"tls"`
	ProtectedLaunch bool   `json:"protectedLaunch,omitempty"`
}

// OpenJobEffectOwner prepares the external Job owner and its private listeners.
// Exactly one installation serves the shared guard for a pinned namespace.
func OpenJobEffectOwner(ctx context.Context, path string) (control, reader, webhook *http.Server, release func(), err error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, nil, nil, errors.New("could not read trusted Job effect owner configuration")
	}
	defer clear(raw)
	var cfg jobEffectConfiguration
	if err := decodeStrictJSON(raw, &cfg, "Job effect owner configuration"); err != nil {
		return nil, nil, nil, nil, err
	}
	budget := cfg.Timeout.Value()
	peers, err := cfg.validate()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	control, err = jobListener(cfg.Control, cfg.Controller.ControlPeerURI).open("Job effect control", budget)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	readerPeers := cfg.ActiveRunPeers
	if cfg.PodRegistration != nil {
		readerPeers = append(slices.Clone(readerPeers), cfg.PodRegistration.PeerURI)
	}
	reader, err = cfg.Reader.open("Job effect readback", min(budget, 3*time.Second), readerPeers...)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if cfg.Webhook != nil {
		webhook, err = cfg.Webhook.listener().open("Job admission webhook", jobAdmissionTimeout)
		if err != nil {
			return nil, nil, nil, nil, err
		}
	}
	release, err = cfg.install(ctx, control, reader, webhook, peers)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return control, reader, webhook, release, nil
}

func (cfg jobEffectConfiguration) validate() ([]string, error) {
	budget := cfg.Timeout.Value()
	if cfg.Version != 1 || budget <= 0 || budget > 15*time.Second || cfg.Control.Address == cfg.Reader.Address ||
		(cfg.Webhook != nil && (cfg.Webhook.Address == cfg.Control.Address || cfg.Webhook.Address == cfg.Reader.Address)) {
		return nil, errors.New("Job effect owner requires version 1, separate listener addresses and a bounded request timeout")
	}
	if cfg.PlanAuthority != nil && !cfg.Authority.ProtectedLaunch {
		return nil, errors.New("separate Job plan authority requires protected launch")
	}
	if cfg.Slot.ControllerHomeAccountID != "" || cfg.Slot.InitialJobComponent != "" {
		if cfg.Slot.ControllerHomeAccountID == "" || cfg.Slot.InitialJobComponent == "" ||
			cfg.PlanAuthority == nil || cfg.PodRegistration == nil {
			return nil, errors.New("installation Job effect requires an exact foreign home, component, protected plan and durable Pod registration")
		}
	}
	if cfg.TrustedImageRegistry != nil && (cfg.PlanAuthority == nil || cfg.TransitionProofs == nil) {
		return nil, errors.New("trusted Job launch requires a protected plan authority and transition proof pins")
	}
	if cfg.Webhook != nil && ((cfg.PlanAuthority != nil && len(cfg.Webhook.PlanAuthorities) == 0) ||
		(len(cfg.Webhook.PlanAuthorities) > 0 && !cfg.Authority.ProtectedLaunch)) {
		return nil, errors.New("protected namespace admission with split authority requires explicit Job plan routes")
	}
	credentials := []string{cfg.Controller.BearerFile, cfg.Kubernetes.TokenFile, cfg.Kubernetes.ReadTokenFile}
	for i, file := range credentials {
		if !validMaterialPath(file) || slices.Contains(credentials[:i], file) {
			return nil, errors.New("Job effect owner requires separate controller, Kubernetes writer and Kubernetes reader credential files")
		}
	}
	peers := []string{cfg.Controller.ControlPeerURI, cfg.Reader.PeerURI}
	peers = append(peers, cfg.ActiveRunPeers...)
	if registration := cfg.PodRegistration; registration != nil {
		if !cfg.Authority.ProtectedLaunch || !jwsv1.ValidJTI(registration.ActivationID) ||
			!workloaddelivery.ValidMaterialDigest(registration.AdmissionProfileDigest) {
			return nil, errors.New("Job Pod registration requires protected launch and exact admission coverage")
		}
		peers = append(peers, registration.PeerURI)
	}
	if cfg.Webhook != nil {
		peers = append(peers, cfg.Webhook.PeerURI)
		if registration := cfg.PodRegistration; registration != nil {
			for _, route := range cfg.Webhook.PlanAuthorities {
				if route.Connection.PeerURI == registration.PeerURI {
					return nil, errors.New("Job Pod registration requires a dedicated launcher identity")
				}
			}
		}
	}
	peers = append(peers, cfg.Controller.Connection.PeerURI, cfg.Authority.PeerURI, cfg.WAL.Owner.PeerURI)
	if cfg.PlanAuthority != nil {
		peers = append(peers, cfg.PlanAuthority.PeerURI)
	}
	for i, peer := range peers {
		if !ownerhttp.ValidPeerURI(peer) || slices.Contains(peers[:i], peer) {
			return nil, errors.New("Job effect owner requires distinct pinned SPIFFE identities for its listeners and upstreams")
		}
	}
	return peers, nil
}

func (cfg jobEffectConfiguration) install(ctx context.Context, control, reader, webhook *http.Server, peers []string) (_ func(), err error) {
	slot := cfg.Slot
	scope := jobledger.Scope{InstallationID: cfg.InstallationID, OwnerID: cfg.OwnerID, TargetID: cfg.TargetID,
		Address: store.Address{AccountID: slot.AccountID, ProjectID: slot.ProjectID, ApplicationID: slot.ApplicationID, EnvironmentID: slot.EnvironmentID}}
	verifier, signer, transitionSigner, err := cfg.proofTrust()
	if err != nil {
		return nil, err
	}
	transitionVerifier, err := cfg.loadTransitionVerifier()
	if err != nil {
		return nil, err
	}
	backend, jobReader, terminalPods, err := cfg.nativeClients()
	if err != nil {
		return nil, err
	}
	budget := cfg.Timeout.Value()
	if cfg.PodRegistration != nil {
		for _, listener := range []*http.Server{control, reader, webhook} {
			if listener != nil && ownerhttp.MatchesPeerURI(listener.TLSConfig.Certificates[0].Leaf, cfg.PodRegistration.PeerURI) {
				return nil, errors.New("Job Pod registration requires an identity separate from each Job listener")
			}
		}
	}
	targets, platform, plans, wal, err := cfg.authorityClients(min(budget, 3*time.Second), peers)
	if err != nil {
		return nil, err
	}
	var releaseRoutes func()
	var releaseTrustedImages func()
	var journal *jobledger.Postgres
	cleanup := func() {
		if journal != nil {
			journal.Shutdown()
		}
		platform.Close()
		if plans != platform {
			plans.Close()
		}
		if releaseRoutes != nil {
			releaseRoutes()
		}
		if releaseTrustedImages != nil {
			releaseTrustedImages()
		}
		_ = targets.Close()
	}
	defer func() {
		if err != nil {
			cleanup()
		}
	}()
	var trustedImages controllertarget.JobTrustedImageChecker
	if cfg.TrustedImageRegistry != nil {
		reserved := slices.Clone(peers)
		for _, listener := range []*http.Server{control, reader, webhook} {
			if listener == nil {
				continue
			}
			leaf := listener.TLSConfig.Certificates[0].Leaf
			if leaf == nil || len(leaf.URIs) != 1 {
				return nil, errors.New("trusted Job launch requires exact listener identities")
			}
			reserved = append(reserved, leaf.URIs[0].String())
		}
		clients := []MTLS{cfg.Controller.Connection.TLS, cfg.Authority.TLS, cfg.WAL.Owner.TLS, cfg.PlanAuthority.TLS}
		if cfg.Webhook != nil {
			for _, route := range cfg.Webhook.PlanAuthorities {
				reserved = append(reserved, route.Connection.PeerURI)
				clients = append(clients, route.Connection.TLS)
			}
		}
		trustedImages, releaseTrustedImages, err = loadJobTrustedImages(cfg.TrustedImageRegistry, cfg.InstallationID, scope.Address,
			min(budget, 3*time.Second), reserved, clients...)
		if err != nil {
			return nil, err
		}
	}
	db, err := cfg.Database.Load()
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if cfg.PodRegistration == nil {
		journal, err = jobledger.OpenPostgres(startup, db, wal)
	} else {
		journal, err = jobledger.OpenPodAdmissionPostgres(startup, db, wal)
	}
	if err != nil {
		return nil, err
	}
	// VerifyNamespace only reads the pinned Namespace. Name completes the slot
	// identity input without a Job read.
	if err := backend.VerifyNamespace(startup, jobledger.Slot{ClusterID: slot.ClusterID,
		Namespace: slot.AccountID, NamespaceUID: slot.NamespaceUID, Name: slot.AccountID}); err != nil {
		return nil, errors.New("Job arbitration namespace identity could not be verified")
	}
	authority, err := controllertarget.NewJobAuthority(controllertarget.JobAuthorityConfig{Scope: scope,
		ControllerID: cfg.Controller.ID, ClusterID: slot.ClusterID, NamespaceUID: slot.NamespaceUID,
		ControllerHomeAccountID: slot.ControllerHomeAccountID, InitialJobComponent: slot.InitialJobComponent,
		Targets: targets, Barrier: verifier, TransitionBarrier: transitionVerifier, TrustedImages: trustedImages,
		ClosedFences: journal, Plans: plans})
	if err != nil {
		return nil, err
	}
	owner, err := jobledger.NewOwner(scope, journal, backend, authority)
	if err != nil {
		return nil, err
	}
	owner, err = owner.WithTerminal(jobReader, platform)
	if err != nil {
		return nil, err
	}
	if registration := cfg.PodRegistration; registration != nil {
		owner, err = owner.WithTerminalPodAdmission(terminalPods, registration.ActivationID, registration.AdmissionProfileDigest)
		if err != nil {
			return nil, err
		}
	}
	owner = owner.WithTransitionSigner(transitionSigner)
	control.Handler, err = jobeffectapi.New(jobeffectapi.Config{Scope: scope, ControllerID: cfg.Controller.ID,
		PeerURI: cfg.Controller.ControlPeerURI, Signer: signer, Timeout: budget}, owner)
	if err != nil {
		return nil, err
	}
	reader.Handler, err = cfg.readbackHandler(scope, journal, owner)
	if err != nil {
		return nil, err
	}
	if cfg.PodRegistration != nil {
		if err := cfg.installPodRegistration(startup, reader, scope, journal, plans); err != nil {
			return nil, err
		}
	}
	if webhook != nil {
		profile := cfg.Webhook
		var verifier jobadmission.RunTemplateVerifier = platform
		if len(profile.PlanAuthorities) > 0 {
			routes, release, err := cfg.loadAdmissionPlanRoutes(min(budget, 3*time.Second), peers)
			if err != nil {
				return nil, err
			}
			verifier, releaseRoutes = routes, release
		}
		admission, err := jobadmission.New(jobadmission.Config{InstallationID: cfg.InstallationID, ClusterID: slot.ClusterID, Namespace: slot.AccountID,
			NamespaceUID: slot.NamespaceUID, SentinelImage: cfg.Kubernetes.SentinelImage, MatchLabels: slot.SelectorLabels,
			Writer: profile.Writer, StatusWriter: profile.StatusWriter, Reservations: journal,
			NamespaceVerifier: backend, RunTemplates: verifier, ProtectedLaunch: cfg.Authority.ProtectedLaunch})
		if err != nil {
			return nil, err
		}
		webhook.Handler = jobWebhook(profile.PeerURI, admission)
	}
	return cleanup, nil
}

func (cfg jobEffectConfiguration) readbackHandler(scope jobledger.Scope, outcomes effectreadback.JobOutcomeReader,
	observer jobeffectapi.ActiveRunObserver) (http.Handler, error) {
	budget := min(cfg.Timeout.Value(), 3*time.Second)
	readOutcome, err := effectreadback.NewJobOwner(effectreadback.JobOwnerConfig{Scope: scope,
		ReaderURI: cfg.Reader.PeerURI, Timeout: budget}, outcomes)
	if err != nil || len(cfg.ActiveRunPeers) == 0 {
		return readOutcome, err
	}
	readActive, err := jobeffectapi.NewActiveRunReader(jobeffectapi.ActiveRunReaderConfig{Scope: scope,
		ControllerID: cfg.Controller.ID, PeerURIs: cfg.ActiveRunPeers, Timeout: budget}, observer)
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() == jobeffectapi.ActiveRunPath {
			readActive.ServeHTTP(w, r)
			return
		}
		readOutcome.ServeHTTP(w, r)
	}), nil
}

func (cfg jobEffectConfiguration) authorityClients(timeout time.Duration, peers []string) (*controllertarget.Client, *jobplatform.Client, *jobplatform.Client, *walauthority.Client, error) {
	controller, err := loadWorkloadOwnerTransport(cfg.Controller.Connection, timeout, peers...)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	peers = append(peers, controller.ClientCertificate.Leaf.URIs[0].String())
	transport, err := loadWorkloadOwnerTransport(ReadOwner{Origin: cfg.Authority.Origin, PeerURI: cfg.Authority.PeerURI,
		TLS: cfg.Authority.TLS}, timeout, peers...)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	peers = append(peers, transport.ClientCertificate.Leaf.URIs[0].String())
	walTransport, err := loadWorkloadOwnerTransport(cfg.WAL.Owner, cfg.WAL.Timeout.Value(), peers...)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("Job WAL client: %w", err)
	}
	wal, err := walauthority.New(walauthority.Config{InstallationID: cfg.InstallationID, Profile: cfg.WAL.Profile, Origin: walTransport.Origin, PeerURI: walTransport.PeerURI,
		RootCAs: walTransport.RootCAs, ClientCertificate: walTransport.ClientCertificate, Timeout: walTransport.Timeout})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	transport.Path = cfg.Authority.Path
	transport.RequestLimit = 4 << 20
	transport.ResponseLimit = 1 << 20
	platform, err := jobplatform.New(transport, cfg.Authority.ProtectedLaunch)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	plans := platform
	if cfg.PlanAuthority != nil {
		peers = append(peers, walTransport.ClientCertificate.Leaf.URIs[0].String())
		plans, err = loadProtectedJobPlanClient(*cfg.PlanAuthority, timeout, peers)
		if err != nil {
			platform.Close()
			return nil, nil, nil, nil, err
		}
	}
	account := cfg.Slot.AccountID
	if cfg.Slot.ControllerHomeAccountID != "" {
		account = cfg.Slot.ControllerHomeAccountID
	}
	targets, err := controllertarget.Open(controllertarget.Config{Origin: controller.Origin, PeerURI: controller.PeerURI,
		RootCAs: controller.RootCAs, ClientCertificate: controller.ClientCertificate, Timeout: timeout,
		Credential: effectTokenFile(cfg.Controller.BearerFile, false), ControllerID: cfg.Controller.ID,
		AccountID: account, PrivateAudience: cfg.Controller.PrivateAudience})
	if err != nil {
		platform.Close()
		if plans != platform {
			plans.Close()
		}
		return nil, nil, nil, nil, err
	}
	return targets, platform, plans, wal, nil
}

func loadProtectedJobPlanClient(owner ReadOwner, budget time.Duration, reserved []string) (*jobplatform.Client, error) {
	transport, err := loadWorkloadOwnerTransport(owner, budget, reserved...)
	if err != nil {
		return nil, err
	}
	transport.Path = jobplatform.ProtectedPlanPath
	transport.RequestLimit, transport.ResponseLimit = 1<<20, 1<<20
	return jobplatform.New(transport, true)
}

func (cfg jobEffectConfiguration) nativeClients() (*jobledger.KubernetesBackend, *kubeobserve.JobReader, *kubeobserve.PodProvenanceReader, error) {
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, nil, nil, err
	}
	native := kubeobserve.Config{Origin: cfg.Kubernetes.Origin, RootCAs: roots, Namespace: cfg.Slot.AccountID,
		MatchLabels: cfg.Slot.SelectorLabels, Credentials: effectTokenFile(cfg.Kubernetes.TokenFile, true), Timeout: cfg.Timeout.Value()}
	namespaceUID := kubeobserve.UID(cfg.Slot.NamespaceUID)
	backend, err := jobledger.NewKubernetesBackend(cfg.Slot.ClusterID, kubeobserve.JobArbiterConfig{
		Config: native, NamespaceUID: namespaceUID, SentinelImage: cfg.Kubernetes.SentinelImage})
	if err != nil {
		return nil, nil, nil, err
	}
	native.Credentials = effectTokenFile(cfg.Kubernetes.ReadTokenFile, true)
	native.Timeout = min(cfg.Timeout.Value(), 3*time.Second)
	reader, err := kubeobserve.NewJobReader(kubeobserve.JobConfig{Config: native, NamespaceUID: namespaceUID,
		CommandMarkerAnnotation: kubeobserve.JobCommandAnnotation})
	if err != nil {
		return nil, nil, nil, err
	}
	var terminalPods *kubeobserve.PodProvenanceReader
	if cfg.PodRegistration != nil {
		terminalPods, err = kubeobserve.NewPodProvenanceReader(kubeobserve.PodProvenanceConfig{Config: native, NamespaceUID: namespaceUID})
		if err != nil {
			return nil, nil, nil, err
		}
	}
	return backend, reader, terminalPods, nil
}

func (cfg jobEffectConfiguration) proofTrust() (*fenceproof.Verifier, *fenceproof.Signer, *fenceproof.TransitionSigner, error) {
	scope := FenceScope{Kind: "jobs", TargetID: cfg.TargetID, Mechanism: jobledger.FenceMechanism}
	verifier, signer, err := loadEffectProofTrust(cfg.Proofs, cfg.Signer, scope, "Job")
	if err != nil {
		return nil, nil, nil, err
	}
	transition, err := loadTransitionEffectSigner(cfg.InstallationID, cfg.Proofs, cfg.Signer, cfg.TransitionSigner, scope,
		cfg.Controller.BearerFile, cfg.Kubernetes.TokenFile, cfg.Kubernetes.ReadTokenFile)
	if err != nil {
		return nil, nil, nil, err
	}
	return verifier, signer, transition, nil
}
