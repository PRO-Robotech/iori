// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

type assignmentControllerConfig struct {
	Version                int                                   `json:"version"`
	InstallationID         string                                `json:"installationId"`
	ColdStart              bool                                  `json:"coldStart,omitempty"`
	StateDirectory         string                                `json:"stateDirectory"`
	StateVolume            string                                `json:"stateVolume,omitempty"`
	PollInterval           Duration                              `json:"pollInterval"`
	Timeout                Duration                              `json:"timeout"`
	Iori                   assignmentControllerIori              `json:"iori"`
	Proofs                 AssignmentProof                       `json:"proofs"`
	Environments           []assignmentControllerEnvironment     `json:"environments"`
	ProjectTemplates       []assignmentControllerProjectTemplate `json:"projectTemplates,omitempty"`
	AccountTemplate        *assignmentControllerAccountTemplate  `json:"accountTemplate,omitempty"`
	DatabaseOrderRuntime   *assignmentDatabaseNativeRuntime      `json:"databaseOrderRuntime,omitempty"`
	DatabaseOrderAudit     *assignmentDatabaseOrderAudit         `json:"databaseOrderAudit,omitempty"`
	DatabaseOpenBaoAudit   *assignmentDatabaseOpenBaoAudit       `json:"databaseOpenBaoAudit,omitempty"`
	DatabaseOrderDirectory *assignmentDatabaseOrderDirectory     `json:"databaseOrderDirectory,omitempty"`

	configFile string
	journal    *assignmentcontroller.Journal
}

func (cfg assignmentControllerConfig) journalAccess() assignmentcontroller.JournalAccess {
	if cfg.journal != nil {
		return cfg.journal.Access()
	}
	if cfg.StateVolume != "" {
		return assignmentcontroller.JournalAccess{}
	}
	return assignmentcontroller.JournalAccessAt(cfg.StateDirectory)
}

type assignmentControllerIori struct {
	ControllerID        string                          `json:"controllerId"`
	AccountID           string                          `json:"accountId"`
	PrivateAudience     string                          `json:"privateAudience"`
	BearerFile          string                          `json:"bearerFile,omitempty"`
	EnrolledCredential  *assignmentControllerCredential `json:"enrolledCredential,omitempty"`
	FederatedCredential *assignmentControllerFederation `json:"federatedCredential,omitempty"`
	Connection          ReadOwner                       `json:"connection"`
}

type assignmentControllerEnvironment struct {
	Address             fenceproof.Address                   `json:"address"`
	Owners              []assignmentControllerOwner          `json:"owners"`
	RoutedBootstrap     *assignmentControllerRouted          `json:"routedBootstrap,omitempty"`
	OrdinaryStatus      []assignmentControllerOrdinaryStatus `json:"ordinaryStatus,omitempty"`
	InitialWorkloadSlot *assignmentControllerInitialSlot     `json:"initialWorkloadSlot,omitempty"`
}

type assignmentControllerProjectTemplate struct {
	AccountID string                      `json:"accountId"`
	ProjectID string                      `json:"projectId"`
	Owners    []assignmentControllerOwner `json:"owners"`
}

type assignmentControllerAccountTemplate struct {
	Owners               []assignmentControllerOwner               `json:"owners"`
	InstallationProjects bool                                      `json:"installationProjects,omitempty"`
	InstallationWorkload *assignmentControllerInstallationWorkload `json:"installationWorkload,omitempty"`
}

type assignmentControllerOrdinaryStatus struct {
	ComponentID      string    `json:"componentId"`
	EvidenceTargetID string    `json:"evidenceTargetId"`
	ClusterID        string    `json:"clusterId"`
	NamespaceUID     string    `json:"namespaceUid"`
	DeploymentUID    string    `json:"deploymentUid"`
	Observer         ReadOwner `json:"observer"`
	Readback         ReadOwner `json:"readback"`
}

type assignmentControllerRouted struct {
	ComponentID       string                                     `json:"componentId"`
	RouteTargetID     string                                     `json:"routeTargetId"`
	RouteID           string                                     `json:"routeId"`
	RouteVersion      string                                     `json:"routeVersion"`
	Slots             []assignmentcontroller.RoutedBootstrapSlot `json:"slots"`
	BootstrapTargetID string                                     `json:"bootstrapTargetId"`
	Sampler           ReadOwner                                  `json:"sampler"`
	NativeSampler     *assignmentControllerNativeSampler         `json:"nativeSampler,omitempty"`
	Status            *assignmentControllerRoutedStatus          `json:"status,omitempty"`
	Successor         *assignmentControllerRoutedSuccessor       `json:"successor,omitempty"`
}

type assignmentControllerRoutedSuccessor struct {
	TargetID      string    `json:"targetId"`
	Sampler       ReadOwner `json:"sampler"`
	NativeSampler ReadOwner `json:"nativeSampler"`
}

type assignmentControllerNativeSampler struct {
	EvidenceTargetID string    `json:"evidenceTargetId"`
	Connection       ReadOwner `json:"connection"`
}

type assignmentControllerRoutedStatus struct {
	Endpoint          string     `json:"endpoint"`
	Capture           ReadOwner  `json:"capture"`
	Readback          ReadOwner  `json:"readback"`
	SuccessorReadback *ReadOwner `json:"successorReadback,omitempty"`
}

type assignmentControllerOwner struct {
	Kind                string                      `json:"kind"`
	TargetID            string                      `json:"targetId"`
	WorkloadComponentID string                      `json:"workloadComponentId,omitempty"`
	JobComponentID      string                      `json:"jobComponentId,omitempty"`
	Control             ReadOwner                   `json:"control"`
	EmbeddedWorkload    *assignmentEmbeddedWorkload `json:"embeddedWorkload,omitempty"`
}

const (
	installationProxyServerURI      = "spiffe://iori-kind.local/owners/iori-proxy"
	installationControllerProxyURI  = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-controller-to-proxy"
	installationAPIProxyURI         = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy"
	installationProxyObserverOrigin = "https://iori-workload-observer.prt-iori.svc.cluster.local"
	installationProxyReadbackOrigin = "https://iori-workload-readback.prt-iori.svc.cluster.local"
	installationProxyWALOrigin      = "https://iori-wal-owner.prt-iori.svc.cluster.local"
	installationProxyPolicyOrigin   = "https://iori-vault-projection-proof.prt-iori.svc.cluster.local"
	installationProxyDatabaseOrigin = installationProxyGuardOrigin + ":19443"
)

type controllerEndpointPin struct {
	Target              store.FenceTarget `json:"target"`
	Origin              string            `json:"origin"`
	PeerURI             string            `json:"peerUri"`
	ClientURI           string            `json:"clientUri"`
	JobComponentID      string            `json:"jobComponentId,omitempty"`
	WorkloadComponentID string            `json:"workloadComponentId,omitempty"`
	EmbeddedBinding     string            `json:"embeddedBinding,omitempty"`
}

type controllerEndpointClaims struct {
	origins, identities                    map[string]bool
	installed                              bool
	proxyLeaf                              []byte
	proxyRoots                             *x509.CertPool
	databaseProvisioner, databaseAdmission bool
}

// AssignmentControllerPoll reports discovery through the optional observer and
// returns an error when the installed runtime cannot continue.
type AssignmentControllerPoll func(context.Context, func(assignmentcontroller.Event), func(error)) error

// AssignmentControllerRuntime owns the polling clients and optional native
// listeners. Drain the listeners before closing the upstream clients.
type AssignmentControllerRuntime struct {
	Poll              AssignmentControllerPoll
	Run               AssignmentControllerPoll
	Interval          time.Duration
	Admission         *http.Server
	DatabaseDirectory *http.Server
	Close             func()
}

// OpenAssignmentController loads the operator's enrollment. Reconciliation
// happens when the caller polls. Installation readiness verifies live
// credential issuance independently of Iori. An enrolled Account starts the
// same discovery loop even when it has no Projects with assignments yet.
func OpenAssignmentController(ctx context.Context, path string, installationProbe bool) (*AssignmentControllerRuntime, error) {
	return openAssignmentController(ctx, path, installationProbe, nil)
}

// OpenAssignmentControllerWithDatabaseOrders connects an installed database
// provider to the native installation poll. The factory supplies trusted
// effect authorities for each confirmed scope and a finite runtime lease.
func OpenAssignmentControllerWithDatabaseOrders(ctx context.Context, path string, installationProbe bool,
	build AssignmentDatabaseOrderRuntimeFactory,
) (*AssignmentControllerRuntime, error) {
	if build == nil {
		return nil, errors.New("assignment controller requires a database order runtime factory")
	}
	return openAssignmentController(ctx, path, installationProbe, build)
}

func openAssignmentController(ctx context.Context, path string, installationProbe bool,
	build AssignmentDatabaseOrderRuntimeFactory,
) (*AssignmentControllerRuntime, error) {
	raw, err := readMaterial(path, 4<<20, false)
	if err != nil {
		return nil, errors.New("could not read trusted assignment controller configuration")
	}
	defer clear(raw)
	var cfg assignmentControllerConfig
	if err := decodeStrictJSON(raw, &cfg, "assignment controller configuration"); err != nil {
		return nil, err
	}
	if err := cfg.installedPublicReferences().resolve(raw); err != nil {
		return nil, err
	}
	cfg.configFile = path
	budget := cfg.Timeout.Value()
	if cfg.Version != 1 || !installationIDPattern.MatchString(cfg.InstallationID) ||
		budget <= 0 || budget > 30*time.Second || cfg.PollInterval.Value() < time.Second || cfg.PollInterval.Value() > time.Minute {
		return nil, errors.New("invalid assignment controller startup configuration")
	}
	if (build != nil || cfg.DatabaseOrderRuntime != nil || cfg.DatabaseOrderAudit != nil || cfg.DatabaseOpenBaoAudit != nil || cfg.DatabaseOrderDirectory != nil) &&
		(cfg.ColdStart || cfg.AccountTemplate == nil || cfg.AccountTemplate.InstallationWorkload == nil ||
			cfg.AccountTemplate.InstallationWorkload.DatabaseOrderRegistry == nil) {
		return nil, errors.New("database order runtime requires the installed assignment database registry")
	}
	if cfg.DatabaseOrderDirectory != nil {
		if _, _, err := cfg.DatabaseOrderDirectory.pins(); err != nil {
			return nil, err
		}
	}
	if err := cfg.validateDatabaseRuntime(build != nil); err != nil {
		return nil, err
	}
	if cfg.ColdStart {
		return cfg.openColdStart(ctx, budget, installationProbe)
	}
	if !validMaterialPath(cfg.StateDirectory) || (cfg.StateVolume != "" &&
		(!validMaterialPath(cfg.StateVolume) || filepath.Join(cfg.StateVolume, "journal") != cfg.StateDirectory)) {
		return nil, errors.New("invalid assignment controller startup configuration")
	}
	if installationProbe && !cfg.Iori.hasNativeCredential() {
		return nil, errors.New("controller installation readiness requires one native credential")
	}
	exact := len(cfg.Environments)
	if template := cfg.AccountTemplate; template != nil {
		if exact != 0 || len(cfg.ProjectTemplates) != 0 || len(template.Owners) == 0 ||
			!cfg.Iori.hasNativeCredential() || cfg.Iori.BearerFile != "" {
			return nil, errors.New("assignment controller Account template requires pinned owners and native enrollment without exact target enrollments")
		}
		cfg.Environments = []assignmentControllerEnvironment{{
			Address: fenceproof.Address{AccountID: cfg.Iori.AccountID},
			Owners:  template.Owners,
		}}
	}
	for _, project := range cfg.ProjectTemplates {
		if project.AccountID != cfg.Iori.AccountID {
			return nil, errors.New("controller Project template must use the enrolled controller account")
		}
		cfg.Environments = append(cfg.Environments, assignmentControllerEnvironment{
			Address: fenceproof.Address{AccountID: project.AccountID, ProjectID: project.ProjectID},
			Owners:  project.Owners,
		})
	}
	if err := cfg.validateEffectOwnerControls(); err != nil {
		return nil, err
	}
	verifier, err := cfg.Proofs.load()
	if err != nil {
		return nil, err
	}
	trust, pin, err := loadControllerEndpoint(cfg.Iori.Connection, budget)
	if err != nil {
		return nil, err
	}
	var journal *assignmentcontroller.Journal
	if cfg.StateVolume != "" {
		journal, err = assignmentcontroller.OpenJournalVolume(cfg.StateVolume)
	} else {
		journal, err = assignmentcontroller.OpenJournal(cfg.StateDirectory)
	}
	if err != nil {
		return nil, err
	}
	cfg.journal = journal
	started := false
	closeJournal := sync.OnceFunc(func() { _ = journal.Close() })
	defer func() {
		if !started {
			closeJournal()
		}
	}()
	workload, err := cfg.loadInstallationWorkload(ctx, pin)
	if err != nil {
		return nil, err
	}
	var closeInstallationWorkload func()
	if workload != nil {
		closeInstallationWorkload = sync.OnceFunc(workload.close)
		defer func() {
			if !started {
				closeInstallationWorkload()
			}
		}()
		if build != nil || cfg.DatabaseOrderDirectory != nil {
			if workload.embedded.local == nil {
				return nil, errors.New("database order runtime requires installed local workload preparation")
			}
			if _, err := workload.embedded.local.preparation.assignmentDatabasePrimaryVault(); err != nil {
				return nil, fmt.Errorf("database order runtime requires the installed database binding authority and mount: %w", err)
			}
		}
		workload.databaseOrderRuntime = build
		federation := *cfg.Iori.FederatedCredential
		federation.Kubernetes.apiCredential = workload.federationCredential
		cfg.Iori.FederatedCredential = &federation
	}
	credential, closeCredential, err := cfg.Iori.openCredential(cfg.InstallationID, pin.ClientURI)
	if err != nil {
		return nil, err
	}
	transport := controllerclient.Config{Origin: trust.Origin, PeerURI: trust.PeerURI,
		RootCAs: trust.RootCAs, ClientCertificate: trust.ClientCertificate, Timeout: budget,
		Credential: credential, ControllerID: cfg.Iori.ControllerID,
		AccountID: cfg.Iori.AccountID, PrivateAudience: cfg.Iori.PrivateAudience}
	var embedded []func()
	closeEmbedded := func() {
		for _, closeOwner := range embedded {
			closeOwner()
		}
	}
	enrollments, err := cfg.loadEnrollments(ctx, pin, transport, workload, func(closeOwner func()) { embedded = append(embedded, closeOwner) })
	if err != nil {
		closeEmbedded()
		closeCredential()
		return nil, err
	}
	reader, err := controllerclient.OpenAccountReader(transport)
	if err != nil {
		closeEmbedded()
		closeCredential()
		return nil, err
	}
	reporter, err := controllerclient.OpenReporter(transport)
	if err != nil {
		_ = reader.Close()
		closeEmbedded()
		closeCredential()
		return nil, err
	}
	closeAll := func() {
		_ = reporter.Close()
		_ = reader.Close()
		closeEmbedded()
		if closeInstallationWorkload != nil {
			closeInstallationWorkload()
		}
		closeJournal()
		closeCredential()
	}
	for i := range enrollments {
		if enrollments[i].RoutedStatus != nil || len(enrollments[i].OrdinaryStatus) > 0 || slices.ContainsFunc(enrollments[i].Owners, func(owner assignmentcontroller.Owner) bool {
			return owner.JobComponentID != ""
		}) {
			enrollments[i].StatusReporter = reporter
		}
		if slices.ContainsFunc(enrollments[i].Owners, func(owner assignmentcontroller.Owner) bool {
			return owner.OrdinaryWorkloadComponentID != ""
		}) {
			enrollments[i].ActiveRevision = journal.ReconcileOrdinaryWorkloads
			enrollments[i].RecoverWorkloads = journal.RecoverOrdinaryWorkloads
		}
	}
	var factories []assignmentcontroller.InstallationWorkloadFactory
	if workload != nil {
		factory, err := workload.factory(ctx, cfg, transport, journal, reader, reporter)
		if err != nil {
			closeAll()
			return nil, err
		}
		factories = append(factories, factory)
	}
	var controller *assignmentcontroller.Controller
	if cfg.AccountTemplate != nil {
		if cfg.AccountTemplate.InstallationProjects {
			controller, err = assignmentcontroller.NewForInstallation(reader, reporter, journal, verifier, enrollments[0], factories...)
		} else {
			controller, err = assignmentcontroller.NewForAccount(reader, reporter, journal, verifier, enrollments[0])
		}
	} else {
		controller, err = assignmentcontroller.New(reader, reporter, journal, verifier, enrollments[:exact], enrollments[exact:]...)
	}
	if err != nil {
		closeAll()
		return nil, err
	}
	if installationProbe {
		if err := probeAssignmentControllerCredential(ctx, budget, credential); err != nil {
			closeAll()
			return nil, err
		}
	}
	admission, err := workload.openNativeWorkloadAdmission(cfg, controller)
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("open workload admission: %w", err)
	}
	poll := func(ctx context.Context, emit func(assignmentcontroller.Event), observe func(error)) error {
		if observe == nil {
			controller.Poll(ctx, emit)
		} else {
			controller.PollWithDiscovery(ctx, emit, observe)
		}
		return nil
	}
	var run AssignmentControllerPoll
	var directory *http.Server
	if workload != nil {
		checks, err := workload.databaseInstallation(cfg)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("prepare database installation checks: %w", err)
		}
		directory, err = workload.openAssignmentDatabaseDirectory(ctx, cfg, checks, admission)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("open database order directory: %w", err)
		}
		run = checks.gate(func(ctx context.Context, emit func(assignmentcontroller.Event), observe func(error)) error {
			return controller.RunInstallation(ctx, cfg.PollInterval.Value(), emit, observe)
		}, cfg.PollInterval.Value())
		run = workload.managedHTTPS().withMetricsMirror(run, managedHTTPSMetricsSyncInterval)
	}
	started = true
	return &AssignmentControllerRuntime{
		Poll: poll, Run: run, Interval: cfg.PollInterval.Value(), Admission: admission,
		DatabaseDirectory: directory, Close: closeAll,
	}, nil
}

// Validate the complete enrollment inventory before opening any runtime dependencies.
func (cfg assignmentControllerConfig) validateEffectOwnerControls() error {
	for _, env := range cfg.Environments {
		for _, owner := range env.Owners {
			switch owner.Kind {
			case "workloads":
				if owner.EmbeddedWorkload == nil || owner.Control != (ReadOwner{}) {
					return errors.New("Deployment effect owners require embeddedWorkload with no control endpoint")
				}
			case "jobs":
				return errors.New("Job effect owners require accountTemplate.installationWorkload.job.native")
			}
		}
	}
	if template := cfg.AccountTemplate; template != nil && template.InstallationWorkload != nil {
		profile := template.InstallationWorkload
		return profile.Job.validate(profile.ClusterID, cfg.Proofs)
	}
	return nil
}

func (cfg assignmentControllerConfig) openColdStart(ctx context.Context, budget time.Duration, installationProbe bool) (*AssignmentControllerRuntime, error) {
	if len(cfg.Environments) != 0 || len(cfg.ProjectTemplates) != 0 || cfg.AccountTemplate != nil ||
		len(cfg.Proofs.Keys) != 0 || cfg.Proofs.Audience != "" || cfg.StateDirectory != "" || cfg.StateVolume != "" {
		return nil, errors.New("assignment controller cold start requires empty target enrollments, no owner proofs and no effect journal")
	}
	if !installationProbe || !cfg.Iori.hasNativeCredential() || cfg.Iori.BearerFile != "" {
		return nil, errors.New("assignment controller cold start requires one native credential and installation readiness")
	}
	// Cold start uses the client TLS pin only to bind the credential receipt.
	_, pin, err := loadControllerEndpoint(cfg.Iori.Connection, budget)
	if err != nil {
		return nil, err
	}
	credential, closeCredential, err := cfg.Iori.openCredential(cfg.InstallationID, pin.ClientURI)
	if err != nil {
		return nil, err
	}
	if err := probeAssignmentControllerCredential(ctx, budget, credential); err != nil {
		closeCredential()
		return nil, err
	}
	poll := func(ctx context.Context, _ func(assignmentcontroller.Event), observe func(error)) error {
		if err := probeAssignmentControllerCredential(ctx, budget, credential); err != nil {
			return err
		}
		if observe != nil {
			observe(errors.New("assignment discovery requires a configured Account, Project or Environment profile"))
		}
		return nil
	}
	return &AssignmentControllerRuntime{Poll: poll, Interval: cfg.PollInterval.Value(), Close: closeCredential}, nil
}

func probeAssignmentControllerCredential(ctx context.Context, budget time.Duration, credential func(context.Context) (string, error)) error {
	probe, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if _, err := credential(probe); err != nil {
		return errors.New("could not verify live controller credential issuance")
	}
	return nil
}

func (cfg assignmentControllerConfig) loadEnrollments(ctx context.Context, iori controllerEndpointPin, transport controllerclient.Config,
	workload *loadedAssignmentInstallationWorkload, addCleanup func(func()),
) ([]assignmentcontroller.Enrollment, error) {
	covered := make(map[store.FenceTarget]bool)
	for _, key := range cfg.Proofs.Keys {
		for _, scope := range key.Scopes {
			if scope.Mechanism == "fenced_at_owner" {
				covered[store.FenceTarget{Kind: scope.Kind, TargetID: scope.TargetID}] = true
			}
		}
	}
	identities := map[string]bool{iori.PeerURI: true, iori.ClientURI: true}
	origins := map[string]bool{iori.Origin: true}
	claims := &controllerEndpointClaims{origins: origins, identities: identities}
	result := make([]assignmentcontroller.Enrollment, 0, len(cfg.Environments))
	for _, env := range cfg.Environments {
		enrollment := assignmentcontroller.Enrollment{Address: env.Address}
		pins := make([]controllerEndpointPin, 0, len(env.Owners))
		for _, owner := range env.Owners {
			target := store.FenceTarget{Kind: owner.Kind, TargetID: owner.TargetID}
			if !covered[target] {
				return nil, errors.New("enrolled target requires a pinned owner proof key")
			}
			if workload != nil {
				scope := ownercontrol.Scope{InstallationID: cfg.InstallationID, ControllerID: cfg.Iori.ControllerID,
					Address: env.Address, Target: target}
				enrollment.Owners = append(enrollment.Owners, assignmentcontroller.Owner{Scope: scope,
					OrdinaryWorkloadComponentID: owner.WorkloadComponentID})
				pins = append(pins, workload.embedded.pin)
				continue
			}
			if owner.EmbeddedWorkload != nil {
				installed, err := cfg.loadEmbeddedWorkload(ctx, owner, claims, nil)
				if err != nil {
					return nil, err
				}
				local, err := cfg.embeddedWorkloadOwner(env, owner, transport, installed, nil, nil)
				if err != nil {
					installed.close()
					return nil, err
				}
				addCleanup(func() {
					local.Close()
					installed.close()
				})
				scope := ownercontrol.Scope{InstallationID: cfg.InstallationID, ControllerID: cfg.Iori.ControllerID,
					Address: env.Address, Target: target}
				enrollment.Owners = append(enrollment.Owners, assignmentcontroller.Owner{Scope: scope, Transport: local,
					OrdinaryWorkloadComponentID: owner.WorkloadComponentID})
				pins = append(pins, installed.pin)
				continue
			}
			trust, pin, err := loadControllerEndpoint(owner.Control, cfg.Timeout.Value())
			if err != nil {
				return nil, err
			}
			if !claimControllerEndpoint(pin, origins, identities) {
				return nil, errors.New("effect owners require distinct pinned endpoints and mTLS identities")
			}
			trust.Path, trust.RequestLimit, trust.ResponseLimit = ownercontrol.Path, 4<<20, 4<<20
			client, err := ownerhttp.New(trust)
			if err != nil {
				return nil, err
			}
			scope := ownercontrol.Scope{InstallationID: cfg.InstallationID, ControllerID: cfg.Iori.ControllerID,
				Address: env.Address, Target: target}
			enrollment.Owners = append(enrollment.Owners, assignmentcontroller.Owner{Scope: scope, Transport: client,
				OrdinaryWorkloadComponentID: owner.WorkloadComponentID, JobComponentID: owner.JobComponentID})
			pin.Target, pin.JobComponentID = target, owner.JobComponentID
			if env.Address.ApplicationID == "" && env.Address.EnvironmentID == "" {
				pin.WorkloadComponentID = owner.WorkloadComponentID
			}
			pins = append(pins, pin)
		}
		slices.SortFunc(pins, func(a, b controllerEndpointPin) int { return store.CompareFenceTargets(a.Target, b.Target) })
		binding, err := json.Marshal(struct {
			OwnerControlVersion                                      int
			InstallationID, ControllerID, AccountID, PrivateAudience string
			Address                                                  fenceproof.Address
			Iori                                                     controllerEndpointPin
			Owners                                                   []controllerEndpointPin
		}{ownercontrol.Version, cfg.InstallationID, cfg.Iori.ControllerID, cfg.Iori.AccountID, cfg.Iori.PrivateAudience, env.Address, iori, pins})
		if err != nil {
			return nil, err
		}
		enrollment.Binding = fmt.Sprintf("sha256:%x", sha256.Sum256(binding))
		if slot := env.InitialWorkloadSlot; slot != nil {
			enrollment.InitialWorkloadSlot, err = slot.load(env.Address, cfg.Iori.FederatedCredential, cfg.Timeout.Value(), nil)
			if err != nil {
				return nil, err
			}
			enrollment.InitialWorkloadSlot.PublishBinding = len(env.Owners) == 1 && env.Owners[0].EmbeddedWorkload != nil
		}
		enrollment.OrdinaryStatus, err = cfg.loadOrdinaryStatus(env, claims)
		if err != nil {
			return nil, err
		}
		if routed := env.RoutedBootstrap; routed != nil {
			if (routed.Status != nil || routed.Successor != nil) && routed.NativeSampler == nil {
				return nil, errors.New("routed status and successor profiles require a pinned native workload sampler")
			}
			trust, pin, err := loadControllerEndpoint(routed.Sampler, min(cfg.Timeout.Value(), 3*time.Second))
			if err != nil {
				return nil, err
			}
			if !claimControllerEndpoint(pin, origins, identities) {
				return nil, errors.New("routed sampler requires a distinct pinned endpoint and mTLS identities")
			}
			sampler, err := rolloutbridge.NewSampleClient(trust)
			if err != nil {
				return nil, err
			}
			encoded, err := json.Marshal(pin)
			if err != nil {
				return nil, err
			}
			bootstrap := &assignmentcontroller.RoutedBootstrap{
				RoutedBootstrapSettings: assignmentcontroller.RoutedBootstrapSettings{ComponentID: routed.ComponentID,
					RouteTargetID: routed.RouteTargetID, RouteID: routed.RouteID, RouteVersion: routed.RouteVersion,
					Slots: routed.Slots, BootstrapTargetID: routed.BootstrapTargetID},
				Sampler: sampler, SamplerBinding: fmt.Sprintf("sha256:%x", sha256.Sum256(encoded)),
			}
			if native := routed.NativeSampler; native != nil {
				evidence := store.FenceTarget{Kind: "workloads", TargetID: native.EvidenceTargetID}
				if !slices.ContainsFunc(enrollment.Owners, func(owner assignmentcontroller.Owner) bool {
					return owner.Target == evidence
				}) {
					return nil, errors.New("native workload sampler requires its evidence target in the protected owner inventory")
				}
				scope := rolloutbridge.NativeSampleScope{
					Route: routeledger.Scope{InstallationID: cfg.InstallationID, TargetID: routed.RouteTargetID,
						RouteID: routed.RouteID, RouteVersion: routed.RouteVersion, Address: store.Address(env.Address)},
					SlotTargetID: routed.BootstrapTargetID, EvidenceTargetID: native.EvidenceTargetID,
					ComponentID: routed.ComponentID, ControllerID: cfg.Iori.ControllerID,
				}
				budget := min(cfg.Timeout.Value(), 3*time.Second)
				bootstrap.Sampler, bootstrap.SamplerBinding, err = bindControllerNativeSampler(sampler, pin,
					native.Connection, scope, budget, origins, identities)
				if err != nil {
					return nil, err
				}
				if next := routed.Successor; next != nil {
					if next.TargetID == routed.BootstrapTargetID ||
						!slices.ContainsFunc(routed.Slots, func(slot assignmentcontroller.RoutedBootstrapSlot) bool {
							return slot.TargetID == next.TargetID
						}) {
						return nil, errors.New("routed successor requires the other enrolled physical slot")
					}
					boundTrust, boundPin, err := loadControllerEndpoint(next.Sampler, budget)
					if err != nil {
						return nil, err
					}
					if !claimControllerEndpoint(boundPin, origins, identities) {
						return nil, errors.New("routed successor requires a distinct bound sampler and mTLS identities")
					}
					bound, err := rolloutbridge.NewSampleClient(boundTrust)
					if err != nil {
						return nil, err
					}
					nextScope := scope
					nextScope.SlotTargetID = next.TargetID
					combined, binding, err := bindControllerNativeSampler(bound, boundPin, next.NativeSampler,
						nextScope, budget, origins, identities)
					if err != nil {
						return nil, err
					}
					bootstrap.Successor = &assignmentcontroller.RoutedSuccessor{
						TargetID: next.TargetID, Sampler: combined, SamplerBinding: binding,
					}
				}
				if observed := routed.Status; observed != nil {
					captureTrust, capturePin, err := loadControllerEndpoint(observed.Capture, min(cfg.Timeout.Value(), 10*time.Second))
					if err != nil {
						return nil, err
					}
					readbackTrust, readbackPin, err := loadControllerEndpoint(observed.Readback, min(cfg.Timeout.Value(), 3*time.Second))
					if err != nil {
						return nil, err
					}
					if !claimControllerEndpoint(capturePin, origins, identities) || !claimControllerEndpoint(readbackPin, origins, identities) {
						return nil, errors.New("routed status requires separate capture and workload readback origins and mTLS identities")
					}
					capture, err := effectreadback.NewActiveRouteClient(scope.Route, observed.Endpoint, captureTrust)
					if err != nil {
						return nil, err
					}
					readback, err := effectreadback.NewWorkloadSnapshotClient(cfg.InstallationID, native.EvidenceTargetID, readbackTrust)
					if err != nil {
						return nil, err
					}
					enrollment.RoutedStatus = &assignmentcontroller.RoutedStatusProfile{
						EvidenceTargetID: native.EvidenceTargetID, Endpoint: observed.Endpoint, Capture: capture, Readback: readback,
					}
					if observed.SuccessorReadback != nil {
						if bootstrap.Successor == nil {
							return nil, errors.New("routed successor readback requires a configured successor slot")
						}
						trust, pin, err := loadControllerEndpoint(*observed.SuccessorReadback, min(cfg.Timeout.Value(), 3*time.Second))
						if err != nil {
							return nil, err
						}
						if !claimControllerEndpoint(pin, origins, identities) {
							return nil, errors.New("routed successor readback requires a distinct pinned endpoint and mTLS identities")
						}
						enrollment.RoutedStatus.SuccessorReadback, err = effectreadback.NewWorkloadSnapshotClient(
							cfg.InstallationID, native.EvidenceTargetID, trust)
						if err != nil {
							return nil, err
						}
					}
				}
			}
			enrollment.RoutedBootstrap = bootstrap
		}
		result = append(result, enrollment)
	}
	return result, nil
}

func (cfg assignmentControllerConfig) loadOrdinaryStatus(env assignmentControllerEnvironment,
	claims *controllerEndpointClaims,
) ([]assignmentcontroller.OrdinaryStatusProfile, error) {
	profiles := make([]assignmentcontroller.OrdinaryStatusProfile, 0, len(env.OrdinaryStatus))
	for _, status := range env.OrdinaryStatus {
		budget := cfg.Timeout.Value()
		observerTrust, readbackTrust, err := loadOrdinaryStatusTransports(status.Observer, status.Readback,
			min(budget, 15*time.Second), budget, claims)
		if err != nil {
			return nil, err
		}
		observer, err := newOrdinaryStatusObserver(observerTrust, cfg.InstallationID,
			store.Address(env.Address), status.EvidenceTargetID, status.ComponentID)
		if err != nil {
			return nil, err
		}
		readback, err := effectreadback.NewWorkloadSnapshotClient(cfg.InstallationID, status.EvidenceTargetID, readbackTrust)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, assignmentcontroller.OrdinaryStatusProfile{
			ComponentID: status.ComponentID, EvidenceTargetID: status.EvidenceTargetID,
			ClusterID: status.ClusterID, NamespaceUID: status.NamespaceUID, DeploymentUID: status.DeploymentUID,
			Observer: observer, Readback: readback,
		})
	}
	return profiles, nil
}

func loadOrdinaryStatusTransports(observer, readback ReadOwner, observerBudget, readbackBudget time.Duration,
	claims *controllerEndpointClaims,
) (ownerhttp.Config, ownerhttp.Config, error) {
	observerTrust, observerPin, err := loadControllerEndpoint(observer, observerBudget)
	if err != nil {
		return ownerhttp.Config{}, ownerhttp.Config{}, err
	}
	readbackTrust, readbackPin, err := loadControllerEndpoint(readback, min(readbackBudget, 3*time.Second))
	if err != nil {
		return ownerhttp.Config{}, ownerhttp.Config{}, err
	}
	if !claims.claimProxyEndpoint(observerPin, observerTrust, installationProxyObserverOrigin) ||
		!claims.claimProxyEndpoint(readbackPin, readbackTrust, installationProxyReadbackOrigin) {
		return ownerhttp.Config{}, ownerhttp.Config{}, errors.New("ordinary status requires distinct observer and readback origins and mTLS identities")
	}
	return observerTrust, readbackTrust, nil
}

func bindControllerNativeSampler(bound *rolloutbridge.SampleClient, boundPin controllerEndpointPin, native ReadOwner,
	scope rolloutbridge.NativeSampleScope, budget time.Duration, origins, identities map[string]bool,
) (*rolloutbridge.NativeBoundPoolSampler, string, error) {
	trust, pin, err := loadControllerEndpoint(native, budget)
	if err != nil {
		return nil, "", err
	}
	if !claimControllerEndpoint(pin, origins, identities) {
		return nil, "", errors.New("native workload sampler requires a distinct pinned endpoint and mTLS identities")
	}
	nativeSampler, err := rolloutbridge.NewNativeSampleClient(trust, scope)
	if err != nil {
		return nil, "", err
	}
	combined, err := rolloutbridge.NewNativeBoundPoolSampler(bound, nativeSampler)
	if err != nil {
		return nil, "", err
	}
	both, err := json.Marshal(struct {
		Bound, Native    controllerEndpointPin
		EvidenceTargetID string
	}{boundPin, pin, scope.EvidenceTargetID})
	if err != nil {
		return nil, "", err
	}
	return combined, fmt.Sprintf("sha256:%x", sha256.Sum256(both)), nil
}

// The installed proxy can use one mTLS pair across roles with different HTTPS
// origins. All other profiles must reserve their identities individually.
func (c *controllerEndpointClaims) installedProxyEndpoint(pin controllerEndpointPin, origin string) bool {
	return c.installed && pin.Origin == origin && pin.PeerURI == installationProxyServerURI && pin.ClientURI == installationControllerProxyURI
}

func (c *controllerEndpointClaims) claimProxyEndpoint(pin controllerEndpointPin, trust ownerhttp.Config, origin string) bool {
	if !c.installedProxyEndpoint(pin, origin) {
		return claimControllerEndpoint(pin, c.origins, c.identities)
	}
	leaf := trust.ClientCertificate.Leaf.Raw
	if c.proxyRoots == nil {
		if !claimControllerEndpoint(pin, c.origins, c.identities) {
			return false
		}
		c.proxyLeaf, c.proxyRoots = leaf, trust.RootCAs
		return true
	}
	if c.origins[pin.Origin] || !bytes.Equal(c.proxyLeaf, leaf) || !c.proxyRoots.Equal(trust.RootCAs) {
		return false
	}
	c.origins[pin.Origin] = true
	return true
}

func claimControllerEndpoint(pin controllerEndpointPin, origins, identities map[string]bool) bool {
	if origins[pin.Origin] || identities[pin.PeerURI] || identities[pin.ClientURI] {
		return false
	}
	origins[pin.Origin], identities[pin.PeerURI], identities[pin.ClientURI] = true, true, true
	return true
}

func loadControllerEndpoint(endpoint ReadOwner, budget time.Duration) (ownerhttp.Config, controllerEndpointPin, error) {
	trust, err := loadWorkloadOwnerTransport(endpoint, budget, endpoint.PeerURI)
	if err != nil {
		return ownerhttp.Config{}, controllerEndpointPin{}, err
	}
	origin, err := ioriclient.NormalizeOrigin(trust.Origin)
	leaf := trust.ClientCertificate.Leaf
	if err != nil || leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return ownerhttp.Config{}, controllerEndpointPin{}, errors.New("invalid assignment controller endpoint or client certificate")
	}
	pin := controllerEndpointPin{Origin: origin, PeerURI: trust.PeerURI, ClientURI: leaf.URIs[0].String()}
	return trust, pin, nil
}

func loadV2ControllerEndpoint(endpoint ReadOwner, budget time.Duration) (ownerhttp.Config, controllerEndpointPin, error) {
	transport, pin, err := loadControllerEndpoint(endpoint, budget)
	if err != nil {
		return transport, pin, err
	}
	transport.ReadClientCertificate = func(ctx context.Context) (tls.Certificate, error) {
		if err := ctx.Err(); err != nil {
			return tls.Certificate{}, err
		}
		return loadAdmissionKeyPair(endpoint.TLS.CertificateFile, endpoint.TLS.KeyFile)
	}
	return transport, pin, nil
}
