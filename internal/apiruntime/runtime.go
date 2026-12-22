// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package apiruntime assembles Iori's transports and production services.
package apiruntime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apigrpc"
	"github.com/PRO-Robotech/iori/internal/apihttp"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/applicationpublish"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics"
	"github.com/PRO-Robotech/iori/internal/dbmigrationapi"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/maintenancehttp"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/regproof"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadusage"
)

type RegistrationPolicy struct {
	NativeOnly      bool
	CatalogRevision string
	ModelRevision   string
	ModelDigest     string
	Provisioners    []service.ProvisionerProfile
	Proofs          *regproof.Verifier
}

type ReferenceOwners struct {
	InstallationID string
	Routes         ownerhttp.Config
	Databases      ownerhttp.Config
	EmptyRoutes    bool
	EmptyDatabases bool
}

func (r ReferenceOwners) open(verifier referencemeta.ActorVerifier) (service.RouteAuthority, service.BindingAuthority, error) {
	var routes service.RouteAuthority = emptyReferenceCatalog{}
	var databases service.BindingAuthority = emptyReferenceCatalog{}
	if !r.EmptyRoutes {
		client, err := referencemeta.NewRoutes(r.InstallationID, r.Routes, verifier)
		if err != nil {
			return nil, nil, fmt.Errorf("configure route metadata owner: %w", err)
		}
		routes = client
	}
	if !r.EmptyDatabases {
		client, err := referencemeta.NewDatabases(r.InstallationID, r.Databases, verifier)
		if err != nil {
			return nil, nil, fmt.Errorf("configure database metadata owner: %w", err)
		}
		databases = client
	}
	return routes, databases, nil
}

// An empty catalog permits API startup before any references have been enrolled.
type emptyReferenceCatalog struct{}

func (emptyReferenceCatalog) CheckRoutes(context.Context, access.Actor, []service.RouteQuery) ([]service.RouteResult, error) {
	return nil, access.ErrUnavailable
}

func (emptyReferenceCatalog) CheckBindings(context.Context, access.Actor, []service.BindingQuery) ([]service.BindingResult, error) {
	return nil, access.ErrUnavailable
}

// MaintenanceConfig supplies a dedicated mTLS listener and its operator admission.
type MaintenanceConfig struct {
	Listener *http.Server
	Contour  *maintenancehttp.Contour
}

// ImagePipeline admits public imports and configures the existing publisher's
// separate mTLS access to the durable journal.
type ImagePipeline struct {
	Registry, Installation string
	PublisherRoots         *x509.CertPool
	IssuerClientCAPEM      []byte
	ServerCertificate      func() (tls.Certificate, error)
}

// Config carries the installed process credentials and signature verifiers.
type Config struct {
	Listeners                apiserver.Config
	Database                 *pgxpool.Config
	OpenDurableCLILogin      CLILoginOpener
	PublicKaname             access.KanameConfig
	PrivateKaname            access.KanameConfig
	EmptyControllerCatalog   bool
	Controllers              apigrpc.ControllerProfileReader
	ControllerDiscoveryPeers []string
	Registration             RegistrationPolicy
	WorkloadEnrollment       *WorkloadEnrollment
	ImagePipeline            *ImagePipeline
	AssignmentProof          *fenceproof.Verifier
	TrustedBuildTransition   *TrustedBuildTransitionConfig
	Preconditions            *service.PreconditionKeys
	Cursors                  *service.CursorKeys
	VaultKeys                *vaultinput.KeyRing
	ReferenceOwners          *ReferenceOwners
	Vault                    VaultConfig
	Maintenance              *MaintenanceConfig
	VaultProjectionAuthority *VaultProjectionAuthorityConfig
	ApplicationMetrics       service.ApplicationMetricsReader
	DatabaseMetrics          *cnpgmetrics.Client
	WorkloadUsage            *workloadusage.Client
	WorkloadUsageCluster     string
	EnvironmentWithdrawal    *service.EnvironmentWithdrawalConfig
	IngressLogs              *ingresslogs.Client
	WorkloadLogs             *ingresslogs.Client
	DatabaseOrderStatus      service.DatabaseOrderStatusReader
	DatabaseMigration        *dbmigrationapi.Config
	ScopedObservationSlots   []apigrpc.ScopedObservationSlot
	ScopedObservationGuards  []apiserver.ScopedObservationGuard
	ProjectionMetadataSlots  []apiserver.ProjectionMetadataSlot
	DatabaseRequests         []DatabaseRequestOffer // Retained to read earlier installation files.

	DatabaseEnrollmentDirectory *DatabaseEnrollmentDirectoryConfig
}

// CLILoginOpener assembles the optional login bridge with the admitted ordinary
// writer pool. The returned close function releases its authentication clients.
type CLILoginOpener func(context.Context, *pgxpool.Pool, store.WALAuthority) (*cliportal.PublicLogin, func() error, error)

// DatabaseRequestOffer is accepted from earlier configurations. Only a fresh
// decision from the installed database owner can authorize a new order.
type DatabaseRequestOffer struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
	Class         string `json:"class"`
}

// TrustedBuildTransitionConfig separates physical owner proof keys and the
// private report database login authorized to submit verified activations.
type TrustedBuildTransitionConfig struct {
	InstallationID string
	ReportDatabase *pgxpool.Config
	Proofs         *fenceproof.TransitionVerifier
}

// Authorities supplies the scoped clients for each independent owner. The
// runtime requires all of them before it can serve the API.
type Authorities struct {
	WAL                store.WALAuthority
	KanameRegistration kanameregistry.Reader
	Registration       service.Registration
	Reservations       service.ReservationAuthority
	RegistrationFacts  service.RegistrationReader
	VaultRegistration  service.VaultRegistrationReader
	Manifests          service.ManifestChecker
	Routes             service.RouteAuthority
	Bindings           service.BindingAuthority
	Assignments        service.AssignmentPlanAuthority
	StatusEvidence     statusevidence.Authority
	Vault              VaultAuthorities
}

type Runtime struct {
	closeACL                func() error
	server                  *apiserver.Server
	pools                   *runtimePools
	public                  *access.Kaname
	private                 controllerAdmission
	vault                   *access.DirectKaname
	maintenance             *access.Kaname
	cliLogin                *cliportal.PublicLogin
	closeCLILogin           func() error
	closeWorkloadEnrollment func() error
}

// New validates and assembles the dependency graph before binding any port.
// The caller closes the returned Runtime after Run returns.
func New(ctx context.Context, cfg Config, authorities Authorities) (_ *Runtime, err error) {
	if err := validate(cfg, authorities); err != nil {
		return nil, err
	}
	if cfg.OpenDurableCLILogin != nil && cfg.Listeners.PublicLogin != nil {
		return nil, errors.New("configure one public CLI login source")
	}
	if cfg.Listeners.GatewayIdentity != nil && (cfg.PublicKaname.ReadTLS == nil ||
		(!cfg.EmptyControllerCatalog && cfg.PrivateKaname.ReadTLS == nil) ||
		(cfg.Vault.Protected != nil && cfg.Vault.Protected.Admission.ReadTLS == nil) ||
		(cfg.WorkloadEnrollment != nil && cfg.WorkloadEnrollment.KanameRESTReadTLS == nil)) {
		return nil, errors.New("protected gateway requires current Kaname TLS material")
	}
	// A token presented on one listener cannot also be issued for the other.
	cfg.PublicKaname.ExcludedAudience = cfg.PrivateKaname.Audience
	cfg.PublicKaname.VaultExchange = authorities.Vault.Exchange
	// Only this listener can select the Gateway browser's dedicated client.
	// Keep the original profile for maintenance and all other authorities.
	publicProfile := cfg.PublicKaname
	if publicProfile.BrowserReadClientID != "" || cfg.Listeners.BrowserSessions != nil {
		return nil, errors.New("browser admission and storage must be configured together by the public API")
	}
	if browser := cfg.Listeners.Browser; browser != nil {
		if cfg.OpenDurableCLILogin == nil || cfg.Listeners.GatewayIdentity == nil ||
			browser.Binding.Audience != publicProfile.Audience || browser.Binding.Issuer != publicProfile.Issuer ||
			browser.Binding.ClientID == "" || browser.Binding.ClientID == publicProfile.PortalClientID {
			return nil, errors.New("browser requires durable sessions, a dedicated client, Gateway mTLS and the public Iori audience")
		}
		publicProfile.BrowserReadClientID = browser.Binding.ClientID
	}
	public, err := access.NewKaname(publicProfile)
	if err != nil {
		return nil, errors.New("could not configure public Kaname admission")
	}
	defer func() {
		if err != nil {
			_ = public.Close()
		}
	}()
	if references := cfg.ReferenceOwners; references != nil {
		routes, databases, err := references.open(public)
		if err != nil {
			return nil, err
		}
		authorities.Routes, authorities.Bindings = routes, databases
	}
	private, err := openControllerAdmission(cfg, public.Audience())
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = private.close()
		}
	}()

	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pools, err := openRuntimePools(startup, cfg.Database, cfg.TrustedBuildTransition, authorities.WAL)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			pools.close()
		}
	}()
	var cliLogin *cliportal.PublicLogin
	var closeCLILogin func() error
	if cfg.OpenDurableCLILogin != nil {
		cliLogin, closeCLILogin, err = cfg.OpenDurableCLILogin(startup, pools.ordinary, authorities.WAL)
		if err != nil {
			return nil, fmt.Errorf("configure durable CLI login: %w", err)
		}
		defer func() {
			if err != nil && closeCLILogin != nil {
				err = errors.Join(err, closeCLILogin())
			}
		}()
		if cliLogin == nil || closeCLILogin == nil {
			return nil, errors.New("durable CLI login requires its handler and close function")
		}
		cfg.Listeners.PublicLogin = cliLogin
		if browser := cfg.Listeners.Browser; browser != nil {
			cfg.Listeners.BrowserSessions, err = cliportal.NewBrowserSessionHandler(pools.ordinary, authorities.WAL, browser.Session, browser.Binding)
			if err != nil {
				return nil, fmt.Errorf("configure Gateway browser storage: %w", err)
			}
		}
	}
	var isolatedReports *pgxpool.Pool
	if cfg.TrustedBuildTransition != nil {
		isolatedReports = pools.reports
	}
	runtimeWAL, err := store.RuntimeAuthority(authorities.WAL, isolatedReports)
	if err != nil {
		return nil, err
	}
	repository, err := store.NewWithRequestPools(pools.ordinary, pools.heavy, pools.reports, runtimeWAL)
	if err != nil {
		return nil, err
	}
	if authorities.KanameRegistration != nil {
		pin := kanameregistry.ModelPin{Revision: cfg.Registration.ModelRevision, Digest: cfg.Registration.ModelDigest}
		registration, err := kanameregistry.New(authorities.KanameRegistration, repository, pin, 3*time.Second)
		if err != nil {
			return nil, fmt.Errorf("configure Kaname registration adapter: %w", err)
		}
		authorities.Registration = registration
		authorities.Reservations = registration
		authorities.RegistrationFacts = registration
		authorities.VaultRegistration = registration
		authorities.Vault.Model = registration.VaultModel()
	}
	probeStore, err := store.New(pools.probes, runtimeWAL)
	if err != nil {
		return nil, err
	}
	var vault *vaultkv.Client
	var vaultAuthority *access.DirectKaname
	var vaultCredentials apihttp.VaultCredentialBinder
	if cfg.Vault.Protected != nil {
		vaultAuthority, err = access.NewDirectKaname(cfg.Vault.Protected.Admission)
		if err != nil {
			return nil, errors.New("could not configure protected Vault Kaname admission")
		}
		defer func() {
			if err != nil {
				_ = vaultAuthority.Close()
			}
		}()
		var humanProjectionPrimaryClientID string
		if cfg.VaultProjectionAuthority != nil && cfg.VaultProjectionAuthority.Handler.HumanProjection != nil {
			humanProjectionPrimaryClientID = cfg.VaultProjectionAuthority.Handler.HumanProjection.PrimaryClientID
		}
		var executor *vaultgrant.ProtectedExecutor
		vault, executor, err = cfg.Vault.openProtected(cfg.Registration, authorities.Vault, public, vaultAuthority, repository, cfg.VaultKeys,
			humanProjectionPrimaryClientID)
		if err == nil {
			vaultCredentials = executor
		}
	} else {
		vault, err = cfg.Vault.open(cfg.Registration, authorities.Vault, public, repository)
	}
	if err != nil {
		return nil, err
	}
	svc, err := assembleService(repository, public, cfg, authorities, vault)
	if err != nil {
		return nil, err
	}
	var closeWorkloadEnrollment func() error
	if cfg.WorkloadEnrollment != nil {
		var enrollment service.WorkloadEnrollmentConfig
		enrollment, closeWorkloadEnrollment, err = cfg.WorkloadEnrollment.open(cfg.PublicKaname)
		if err != nil {
			return nil, fmt.Errorf("configure workload enrollment: %w", err)
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, closeWorkloadEnrollment())
			}
		}()
		svc, err = svc.WithWorkloadEnrollment(enrollment)
		if err != nil {
			return nil, fmt.Errorf("configure workload enrollment: %w", err)
		}
	}
	var maintenanceAuthority *access.Kaname
	if maintenance := cfg.Maintenance; maintenance != nil {
		if maintenance.Listener == nil || maintenance.Contour == nil || maintenance.Listener.Handler != nil {
			return nil, errors.New("maintenance API requires a separate listener and operator contour")
		}
		operatorAuthority := public
		if maintenance.Contour.UsesOperatorTrustDomain() {
			admission := cfg.PublicKaname
			admission.RequireDirectAudience = true
			admission.ServiceAccountClients = nil
			admission.VaultExchange = nil
			maintenanceAuthority, err = access.NewKaname(admission)
			if err != nil {
				return nil, fmt.Errorf("configure direct Kaname maintenance operator admission: %w", err)
			}
			defer func() {
				if err != nil {
					_ = maintenanceAuthority.Close()
				}
			}()
			operatorAuthority = maintenanceAuthority
		}
		closer, err := service.NewVaultMaintenance(repository, operatorAuthority, authorities.Registration, maintenance.Contour, cfg.VaultKeys)
		if err != nil {
			return nil, err
		}
		handler, err := maintenance.Contour.Handler(closer)
		if err != nil {
			return nil, err
		}
		maintenance.Listener.Handler = handler
		cfg.Listeners.Maintenance = maintenance.Listener
	}
	var closeACL func() error
	if cfg.VaultProjectionAuthority != nil {
		listener, openErr := cfg.openVaultProjectionAuthority(repository, authorities.Vault.Model, svc)
		if openErr != nil {
			return nil, openErr
		}
		if cfg.DatabaseEnrollmentDirectory != nil {
			if err := cfg.mountDatabaseEnrollmentDirectory(startup, listener, pools.ordinary, svc, runtimeWAL); err != nil {
				return nil, fmt.Errorf("configure database enrollment directory: %w", err)
			}
		}
		cfg.Listeners.VaultProjectionAuthority = listener
		if cfg.VaultProjectionAuthority.ACL != nil {
			cfg.Listeners.ACLController, closeACL, err = cfg.openACLController(startup, authorities.WAL)
			if err != nil {
				return nil, err
			}
			defer func() {
				if err != nil {
					err = errors.Join(err, closeACL())
				}
			}()
		}
	}
	if pipeline := cfg.ImagePipeline; pipeline != nil {
		cfg.Listeners.ImagePipeline, err = applicationpublish.NewGate(pipeline.Registry, pipeline.Installation, public, repository, repository)
		if err != nil {
			return nil, err
		}
		authority, err := applicationpublish.NewAuthority(pipeline.Registry, pipeline.Installation, repository, repository, public)
		if err != nil {
			return nil, err
		}
		cfg.Listeners.ImageImportAuthority, err = applicationpublish.NewAuthorityServer(pipeline.ServerCertificate, pipeline.PublisherRoots, authority)
		if err != nil {
			return nil, err
		}
		if native := cfg.VaultProjectionAuthority; native != nil && native.NativeWorkloads != nil {
			if cfg.WorkloadEnrollment == nil || pipeline.Installation != cfg.Vault.InstallationID {
				return nil, errors.New("managed HTTPS requires a single enrolled installation")
			}
			assignments := &managedIssuerAuthority{projection: cfg.nativeProjection(repository, svc), repo: repository}
			if err := assignments.mount(cfg.Listeners.ImageImportAuthority, pipeline.IssuerClientCAPEM); err != nil {
				return nil, err
			}
			svc = svc.WithManagedIssuerLookup(assignments.lookup)
		}
	}
	metrics := prometheus.NewRegistry()
	for _, entry := range pools.entries() {
		if err := metrics.Register(db.NewPoolStatsCollector("iori", entry.name, *entry.pool)); err != nil {
			return nil, errors.New("could not configure PostgreSQL metrics")
		}
	}
	publicMetrics, err := apihttp.NewMetrics(metrics)
	if err != nil {
		return nil, errors.New("could not configure public HTTP metrics")
	}
	privateMetrics, err := grpcsrv.NewServerLatency(metrics)
	if err != nil {
		return nil, errors.New("could not configure private gRPC metrics")
	}
	host, err := apiserver.New(cfg.Listeners, apiserver.Dependencies{
		Service: svc, PublicAuthority: public, PrivateAuthority: private.authority, ControllerVerifier: private.verifier,
		EmptyControllerCatalog: cfg.EmptyControllerCatalog,
		VaultCredentials:       vaultCredentials, ScopedObservationSlots: cfg.ScopedObservationSlots, ScopedObservationGuards: cfg.ScopedObservationGuards,
		ProjectionMetadataSlots: cfg.ProjectionMetadataSlots,
		CheckReadiness: func(ctx context.Context) (error, error) {
			return probeStore.CheckReadiness(ctx, pools.reportProbes)
		},
		Metrics: promhttp.HandlerFor(metrics, promhttp.HandlerOpts{}), PublicMetrics: publicMetrics, PrivateMetrics: privateMetrics,
	})
	if err != nil {
		return nil, err
	}
	return &Runtime{closeACL: closeACL, server: host, pools: pools, public: public, private: private, vault: vaultAuthority, maintenance: maintenanceAuthority,
		cliLogin: cliLogin, closeCLILogin: closeCLILogin, closeWorkloadEnrollment: closeWorkloadEnrollment}, nil
}

func (r *Runtime) Run(ctx context.Context) error {
	workerContext, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	if r.cliLogin != nil {
		workers.Go(func() { r.cliLogin.RunCleanup(workerContext) })
	}
	err := r.server.Run(ctx)
	cancel()
	workers.Wait()
	return err
}

func (r *Runtime) Close() error {
	r.pools.close()
	err := errors.Join(r.public.Close(), r.private.close())
	if r.closeACL != nil {
		err = errors.Join(err, r.closeACL())
	}
	if r.closeCLILogin != nil {
		err = errors.Join(err, r.closeCLILogin())
	}
	if r.vault != nil {
		err = errors.Join(err, r.vault.Close())
	}
	if r.maintenance != nil {
		err = errors.Join(err, r.maintenance.Close())
	}
	if r.closeWorkloadEnrollment != nil {
		err = errors.Join(err, r.closeWorkloadEnrollment())
	}
	return err
}

type controllerAdmission struct {
	authority access.Authority
	verifier  apigrpc.ControllerVerifier
	kaname    *access.Kaname
}

func (a controllerAdmission) close() error {
	if a.kaname == nil {
		return nil
	}
	return a.kaname.Close()
}

func openControllerAdmission(cfg Config, publicAudience string) (controllerAdmission, error) {
	if cfg.EmptyControllerCatalog {
		closed := apigrpc.ClosedControllerAdmission{}
		return controllerAdmission{authority: closed, verifier: closed}, nil
	}
	cfg.PrivateKaname.ExcludedAudience = publicAudience
	cfg.PrivateKaname.VaultExchange = nil
	kaname, err := access.NewKaname(cfg.PrivateKaname)
	if err != nil {
		return controllerAdmission{}, errors.New("could not configure controller Kaname admission")
	}
	verifier, err := apigrpc.NewBoundControllerVerifier(kaname, cfg.Controllers, apigrpc.ControllerAudiences{
		Public: publicAudience, Private: kaname.Audience(), DiscoveryPeers: cfg.ControllerDiscoveryPeers,
	})
	if err != nil {
		_ = kaname.Close()
		return controllerAdmission{}, fmt.Errorf("configure controller admission: %w", err)
	}
	return controllerAdmission{authority: kaname, verifier: verifier, kaname: kaname}, nil
}

func validate(cfg Config, authorities Authorities) error {
	references := cfg.ReferenceOwners
	hasRoutes := configuredAuthority(authorities.Routes)
	hasBindings := configuredAuthority(authorities.Bindings)
	hasNativeRegistration := authorities.KanameRegistration != nil
	switch {
	case cfg.Database == nil:
		return errors.New("API requires a PostgreSQL runtime configuration")
	case cfg.DatabaseEnrollmentDirectory != nil && cfg.VaultProjectionAuthority == nil:
		return errors.New("database enrollment directory requires the native workload projection")
	case cfg.PublicKaname.Issuer == "" || cfg.PublicKaname.Issuer != cfg.PrivateKaname.Issuer ||
		cfg.PublicKaname.Audience == "" || cfg.PrivateKaname.Audience == "" ||
		cfg.PublicKaname.Audience == cfg.PrivateKaname.Audience:
		return errors.New("API requires one Kaname issuer and distinct public and controller audiences")
	case cfg.EmptyControllerCatalog && (cfg.Controllers != nil || len(cfg.ControllerDiscoveryPeers) != 0 || len(cfg.ScopedObservationSlots) != 0 ||
		len(cfg.ScopedObservationGuards) != 0 || len(cfg.ProjectionMetadataSlots) != 0 || !emptyPrivateKaname(cfg.PrivateKaname)):
		return errors.New("an empty controller catalog requires only the private issuer and audience with no controller profiles or scoped observation")
	case cfg.EmptyControllerCatalog && (cfg.AssignmentProof != nil || cfg.TrustedBuildTransition != nil ||
		authorities.Assignments != nil || authorities.StatusEvidence != nil):
		return errors.New("an empty controller catalog cannot install proof, placement or effect authorities")
	case !cfg.EmptyControllerCatalog && (cfg.PrivateKaname.PortalClientID != "" ||
		len(cfg.PrivateKaname.ServiceAccountClients) == 0 || !configuredAuthority(cfg.Controllers)):
		return errors.New("API requires installed service accounts and profiles for controller admission")
	case cfg.Preconditions == nil || cfg.Cursors == nil || cfg.VaultKeys == nil:
		return errors.New("API requires dedicated precondition, cursor and Vault keyrings")
	case cfg.Registration.NativeOnly && !configuredAuthority(authorities.KanameRegistration):
		return errors.New("native-only registration requires a usable native Kaname registration reader")
	case cfg.Registration.NativeOnly && (cfg.Registration.Proofs != nil || len(cfg.Registration.Provisioners) != 0):
		return errors.New("native-only registration cannot configure signed proof verification")
	case !cfg.Registration.NativeOnly && cfg.Registration.Proofs == nil:
		return errors.New("API requires a registration proof verifier")
	case !cfg.EmptyControllerCatalog && cfg.AssignmentProof == nil:
		return errors.New("API requires an assignment proof verifier")
	case cfg.TrustedBuildTransition != nil &&
		(cfg.TrustedBuildTransition.InstallationID == "" || cfg.TrustedBuildTransition.ReportDatabase == nil ||
			cfg.TrustedBuildTransition.Proofs == nil ||
			cfg.TrustedBuildTransition.ReportDatabase.ConnConfig.User == cfg.Database.ConnConfig.User):
		return errors.New("trusted-build transitions require the installed owner keys and a separate report database login")
	case !configuredAuthority(authorities.WAL):
		return errors.New("API requires an independent WAL authority")
	case hasNativeRegistration && !configuredAuthority(authorities.KanameRegistration):
		return errors.New("API requires a usable native Kaname registration reader")
	case hasNativeRegistration && (authorities.Registration != nil || authorities.Reservations != nil ||
		authorities.RegistrationFacts != nil || authorities.VaultRegistration != nil || authorities.Vault.Model != nil):
		return errors.New("API requires one source of Kaname registration and Project readers")
	case !hasNativeRegistration && (!configuredAuthority(authorities.Registration) || !configuredAuthority(authorities.Reservations) ||
		!configuredAuthority(authorities.RegistrationFacts) || !configuredAuthority(authorities.VaultRegistration)):
		return errors.New("API requires the exact Kaname registration and Project readers")
	case references != nil && (hasRoutes || hasBindings):
		return errors.New("API requires one source of route and binding readers")
	case references != nil && ((references.EmptyRoutes && !reflect.ValueOf(references.Routes).IsZero()) ||
		(references.EmptyDatabases && !reflect.ValueOf(references.Databases).IsZero())):
		return errors.New("an empty reference catalog cannot configure an owner")
	case references != nil && !references.EmptyRoutes && !references.EmptyDatabases &&
		references.Routes.PeerURI == references.Databases.PeerURI:
		return errors.New("API requires independent route and database metadata owner identities")
	case !configuredAuthority(authorities.Manifests) || (references == nil && (!hasRoutes || !hasBindings)):
		return errors.New("API requires the manifest, route and binding readers")
	case !cfg.EmptyControllerCatalog && (!configuredAuthority(authorities.Assignments) || !configuredAuthority(authorities.StatusEvidence)):
		return errors.New("API requires placement and effect evidence authorities")
	}
	return checkVaultConfig(cfg, authorities.Vault, hasNativeRegistration)
}

func emptyPrivateKaname(cfg access.KanameConfig) bool {
	cfg.Issuer, cfg.Audience = "", ""
	return reflect.ValueOf(cfg).IsZero()
}

// An interface can contain a typed nil without providing an authority.
func configuredAuthority(authority any) bool {
	value := reflect.ValueOf(authority)
	switch value.Kind() {
	case reflect.Invalid:
		return false
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return !value.IsNil()
	default:
		return true
	}
}
