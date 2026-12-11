// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package apiruntime assembles Iori's transports and production services.
package apiruntime

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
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
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/maintenancehttp"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/regproof"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

type RegistrationPolicy struct {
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
}

// MaintenanceConfig supplies a dedicated mTLS listener and its operator bindings.
type MaintenanceConfig struct {
	Listener *http.Server
	Contour  *maintenancehttp.Contour
}

// Config carries the installed process credentials and signature verifiers.
type Config struct {
	Listeners                apiserver.Config
	Database                 *pgxpool.Config
	PublicKaname             access.KanameConfig
	PrivateKaname            access.KanameConfig
	Controllers              apigrpc.ControllerProfileReader
	Registration             RegistrationPolicy
	AssignmentProof          *fenceproof.Verifier
	TrustedBuildTransition   *TrustedBuildTransitionConfig
	Preconditions            *service.PreconditionKeys
	Cursors                  *service.CursorKeys
	VaultKeys                *vaultinput.KeyRing
	ReferenceOwners          *ReferenceOwners
	Vault                    VaultConfig
	Maintenance              *MaintenanceConfig
	VaultProjectionAuthority *VaultProjectionAuthorityConfig
	ScopedObservationSlots   []apigrpc.ScopedObservationSlot
	ScopedObservationGuards  []apiserver.ScopedObservationGuard
	ProjectionMetadataSlots  []apiserver.ProjectionMetadataSlot
	DatabaseRequests         []DatabaseRequestAccess
}

// DatabaseRequestAccess enrolls one authenticated requester for one offered
// class in one exact Environment. An empty actor account matches only a token
// without an active account claim.
type DatabaseRequestAccess struct {
	AccountID      string `json:"accountId"`
	ProjectID      string `json:"projectId"`
	ApplicationID  string `json:"applicationId"`
	EnvironmentID  string `json:"environmentId"`
	ActorSubjectID string `json:"actorSubjectId"`
	ActorClientID  string `json:"actorClientId"`
	ActorAccountID string `json:"actorAccountId,omitempty"`
	Class          string `json:"class"`
}

func databaseRequestAccess(configured []DatabaseRequestAccess) (func(access.Actor, store.Address, string) bool, error) {
	approved := make(map[DatabaseRequestAccess]struct{}, len(configured))
	for _, entry := range configured {
		kind, subject, _ := strings.Cut(entry.ActorSubjectID, ":")
		if (kind != "user" && kind != "service_account") || !jwsv1.ValidID(subject) || !jwsv1.ValidID(entry.ActorClientID) ||
			!jwsv1.ValidID(entry.AccountID) || !jwsv1.ValidID(entry.ProjectID) ||
			!jwsv1.ValidApplicationID(entry.ApplicationID) || !jwsv1.ValidEnvironmentID(entry.EnvironmentID) ||
			(entry.ActorAccountID != "" && entry.ActorAccountID != entry.AccountID) ||
			(kind == "service_account" && entry.ActorAccountID == "") || entry.Class != spec.DatabaseClassPostgresSmall {
			return nil, errors.New("database requests require an exact environment, requester and supported class")
		}
		if _, duplicate := approved[entry]; duplicate {
			return nil, errors.New("duplicate database request access enrollment")
		}
		approved[entry] = struct{}{}
	}
	return func(actor access.Actor, address store.Address, class string) bool {
		_, allowed := approved[DatabaseRequestAccess{
			AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
			ActorSubjectID: actor.SubjectID, ActorClientID: actor.ClientID, ActorAccountID: actor.AccountID, Class: class,
		}]
		return allowed
	}, nil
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
	server *apiserver.Server
	pools  *runtimePools
	public *access.Kaname
	worker *access.Kaname
	vault  *access.DirectKaname
}

// New validates and assembles the dependency graph before binding any port.
// The caller closes the returned Runtime after Run returns.
func New(ctx context.Context, cfg Config, authorities Authorities) (_ *Runtime, err error) {
	if err := validate(cfg, authorities); err != nil {
		return nil, err
	}
	// A token presented on one listener cannot also be issued for the other.
	cfg.PublicKaname.ExcludedAudience = cfg.PrivateKaname.Audience
	cfg.PrivateKaname.ExcludedAudience = cfg.PublicKaname.Audience
	cfg.PublicKaname.VaultExchange = authorities.Vault.Exchange
	cfg.PrivateKaname.VaultExchange = nil
	public, err := access.NewKaname(cfg.PublicKaname)
	if err != nil {
		return nil, errors.New("could not configure public Kaname admission")
	}
	defer func() {
		if err != nil {
			_ = public.Close()
		}
	}()
	if references := cfg.ReferenceOwners; references != nil {
		routes, err := referencemeta.NewRoutes(references.InstallationID, references.Routes, public)
		if err != nil {
			return nil, fmt.Errorf("configure route metadata owner: %w", err)
		}
		databases, err := referencemeta.NewDatabases(references.InstallationID, references.Databases, public)
		if err != nil {
			return nil, fmt.Errorf("configure database metadata owner: %w", err)
		}
		authorities.Routes, authorities.Bindings = routes, databases
	}
	worker, err := access.NewKaname(cfg.PrivateKaname)
	if err != nil {
		return nil, errors.New("could not configure controller Kaname admission")
	}
	defer func() {
		if err != nil {
			_ = worker.Close()
		}
	}()
	controller, err := apigrpc.NewBoundControllerVerifier(worker, cfg.Controllers, apigrpc.ControllerAudiences{
		Public: public.Audience(), Private: worker.Audience(),
	})
	if err != nil {
		return nil, fmt.Errorf("configure controller admission: %w", err)
	}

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
	repository, err := store.NewWithRequestPools(pools.ordinary, pools.heavy, pools.reports, authorities.WAL)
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
	probeStore, err := store.New(pools.probes, authorities.WAL)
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
		var executor *vaultgrant.ProtectedExecutor
		vault, executor, err = cfg.Vault.openProtected(cfg.Registration, authorities.Vault, public, vaultAuthority, repository, cfg.VaultKeys)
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
	if maintenance := cfg.Maintenance; maintenance != nil {
		if maintenance.Listener == nil || maintenance.Contour == nil || maintenance.Listener.Handler != nil {
			return nil, errors.New("maintenance API requires a separate listener and operator contour")
		}
		closer, err := service.NewVaultMaintenance(repository, public, authorities.Registration, maintenance.Contour, cfg.VaultKeys)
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
	if cfg.VaultProjectionAuthority != nil {
		listener, err := cfg.openVaultProjectionAuthority(repository, authorities.Vault.Model)
		if err != nil {
			return nil, err
		}
		cfg.Listeners.VaultProjectionAuthority = listener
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
		Service: svc, PublicAuthority: public, PrivateAuthority: worker, ControllerVerifier: controller,
		VaultCredentials: vaultCredentials, ScopedObservationSlots: cfg.ScopedObservationSlots, ScopedObservationGuards: cfg.ScopedObservationGuards,
		ProjectionMetadataSlots: cfg.ProjectionMetadataSlots,
		CheckReadiness:          probeStore.CheckReadiness,
		Metrics:                 promhttp.HandlerFor(metrics, promhttp.HandlerOpts{}), PublicMetrics: publicMetrics, PrivateMetrics: privateMetrics,
	})
	if err != nil {
		return nil, err
	}
	return &Runtime{server: host, pools: pools, public: public, worker: worker, vault: vaultAuthority}, nil
}

func (r *Runtime) Run(ctx context.Context) error { return r.server.Run(ctx) }

func (r *Runtime) Close() error {
	r.pools.close()
	err := errors.Join(r.public.Close(), r.worker.Close())
	if r.vault != nil {
		err = errors.Join(err, r.vault.Close())
	}
	return err
}

func validate(cfg Config, authorities Authorities) error {
	hasRoutes := configuredAuthority(authorities.Routes)
	hasBindings := configuredAuthority(authorities.Bindings)
	hasNativeRegistration := authorities.KanameRegistration != nil
	switch {
	case cfg.Database == nil:
		return errors.New("API requires a PostgreSQL runtime configuration")
	case cfg.PublicKaname.Issuer == "" || cfg.PublicKaname.Issuer != cfg.PrivateKaname.Issuer ||
		cfg.PublicKaname.Audience == "" || cfg.PrivateKaname.Audience == "" ||
		cfg.PublicKaname.Audience == cfg.PrivateKaname.Audience:
		return errors.New("API requires one Kaname issuer and distinct public and controller audiences")
	case cfg.PrivateKaname.PortalClientID != "" || len(cfg.PrivateKaname.ServiceAccountClients) == 0 || !configuredAuthority(cfg.Controllers):
		return errors.New("API requires installed service accounts and profiles for controller admission")
	case cfg.Preconditions == nil || cfg.Cursors == nil || cfg.VaultKeys == nil:
		return errors.New("API requires dedicated precondition, cursor and Vault keyrings")
	case cfg.Registration.Proofs == nil || cfg.AssignmentProof == nil:
		return errors.New("API requires registration and assignment proof verifiers")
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
	case cfg.ReferenceOwners != nil && (hasRoutes || hasBindings):
		return errors.New("API requires one source of route and binding readers")
	case cfg.ReferenceOwners != nil && cfg.ReferenceOwners.Routes.PeerURI == cfg.ReferenceOwners.Databases.PeerURI:
		return errors.New("API requires independent route and database metadata owner identities")
	case !configuredAuthority(authorities.Manifests) || (cfg.ReferenceOwners == nil && (!hasRoutes || !hasBindings)):
		return errors.New("API requires the manifest, route and binding readers")
	case !configuredAuthority(authorities.Assignments) || !configuredAuthority(authorities.StatusEvidence):
		return errors.New("API requires placement and effect evidence authorities")
	}
	return checkVaultConfig(cfg, authorities.Vault, hasNativeRegistration)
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
