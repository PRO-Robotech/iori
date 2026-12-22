// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// InstalledAuthorities are the externally supplied registration and Vault
// grant authorities.
type InstalledAuthorities struct {
	// KanameRegistration supplies all registration reads via the shared adapter.
	// Configure it without the direct readers or Vault.Model.
	KanameRegistration kanameregistry.Reader
	Registration       service.Registration
	Reservations       service.ReservationAuthority
	RegistrationFacts  service.RegistrationReader
	VaultRegistration  service.VaultRegistrationReader
	Vault              VaultKanameAuthorities
}

type VaultKanameAuthorities struct {
	Model    vaultgrant.ModelReader
	Exchange access.VaultExchangeTransport
}

// OpenRuntime assembles the installation without accepting traffic. Call close
// after Run returns to retire the listeners' dependencies and idle transports.
func OpenRuntime(ctx context.Context, path string, owners InstalledAuthorities) (*apiruntime.Runtime, func() error, error) {
	config, err := Load(path)
	if err != nil {
		return nil, nil, err
	}
	return config.openRuntime(ctx, owners)
}

// OpenInstalledRuntime uses only the configured installation authorities.
func OpenInstalledRuntime(ctx context.Context, path string, kubernetes bool) (*apiruntime.Runtime, func() error, error) {
	config, err := Load(path)
	if err != nil {
		return nil, nil, err
	}
	if config.Runtime.KanameAuthorities == nil {
		return nil, nil, errors.New("runtime.kanameAuthorities is required for the installed API")
	}
	if kubernetes {
		if err := config.validateKubernetesProfile(); err != nil {
			return nil, nil, err
		}
	}
	return config.openRuntime(ctx, InstalledAuthorities{})
}

func (config Config) openRuntime(ctx context.Context, owners InstalledAuthorities) (_ *apiruntime.Runtime, _ func() error, err error) {
	var tasks *controlpull.Queue
	if config.needsInfrastructureController() {
		tasks, err = controlpull.Listen(ctx, infrastructureSocket)
		if err != nil {
			return nil, nil, fmt.Errorf("open local infrastructure API: %w", err)
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, tasks.Close())
			}
		}()
	}
	loaded, err := config.loadRuntime(tasks)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			loaded.DatabaseMigration.Close()
		}
	}()
	loaded.Vault, err = config.LoadVaultRuntime()
	if err != nil {
		return nil, nil, fmt.Errorf("configure Vault profile: %w", err)
	}
	defer clear(loaded.Vault.MetadataKey.Key)
	if loaded.Vault.Protected != nil {
		defer clear(loaded.Vault.Protected.BodyKey)
	}
	var closeLogin func() error
	if config.CLILogin != nil && config.CLILogin.Postgres != nil {
		admission := loaded
		loaded.OpenDurableCLILogin = func(ctx context.Context, pool *pgxpool.Pool, wal store.WALAuthority) (*cliportal.PublicLogin, func() error, error) {
			return config.openDurableCLILogin(ctx, admission, pool, wal)
		}
	} else if config.CLILogin != nil {
		loaded.Listeners.PublicLogin, closeLogin, err = config.CLILogin.open(loaded)
		if err != nil {
			return nil, nil, fmt.Errorf("configure public CLI login: %w", err)
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, closeLogin())
			}
		}()
	}
	projection, effectPeer, err := config.loadVaultProjectionAuthority(loaded)
	if err != nil {
		return nil, nil, err
	}
	if err := config.attachWorkloadObservations(ctx, projection, tasks); err != nil {
		return nil, nil, fmt.Errorf("configure infrastructure workload observations: %w", err)
	}
	if err := config.attachCNPGKindWriterFence(ctx, projection, tasks); err != nil {
		return nil, nil, fmt.Errorf("configure Kind CNPG writer fence: %w", err)
	}
	loaded.DatabaseEnrollmentDirectory, err = config.loadDatabaseEnrollmentDirectory(projection)
	if err != nil {
		return nil, nil, err
	}
	var closeKaname func() error
	if profile := config.Runtime.KanameAuthorities; profile != nil {
		if owners != (InstalledAuthorities{}) {
			return nil, nil, errors.New("configure Kaname authorities from exactly one source")
		}
		if protected := loaded.Vault.Protected; protected != nil {
			admission := []access.KanameConfig{loaded.PublicKaname, loaded.PrivateKaname, protected.Admission}
			descriptor, registration, err := config.loadInstalledRegistration(&effectPeer, admission)
			if err != nil {
				return nil, nil, fmt.Errorf("configure native Kaname registration: %w", err)
			}
			client, err := kanameauthority.OpenRegistration(descriptor, registration)
			if err != nil {
				return nil, nil, fmt.Errorf("configure native Kaname registration: %w", err)
			}
			owners.KanameRegistration = client
			closeKaname = client.Close
		} else {
			directVault := config.Platform.Vault.AuthMode == vaultkv.AuthKanameJWT
			clients, err := profile.open(config.Platform.Vault.Caller, directVault, loaded.PublicKaname, loaded.PrivateKaname)
			if err != nil {
				return nil, nil, fmt.Errorf("configure Kaname authorities: %w", err)
			}
			owners.KanameRegistration = clients
			owners.Vault.Exchange = clients
			closeKaname = clients.Close
		}
	}
	defer func() {
		if err != nil && closeKaname != nil {
			err = errors.Join(err, closeKaname())
		}
	}()
	var effectReader *kanameauthority.EffectReader
	if projection != nil {
		effectReader, err = kanameauthority.OpenEffectReader(effectPeer)
		if err != nil {
			return nil, nil, fmt.Errorf("configure Vault projection IAM: %w", err)
		}
		projection.Subjects = effectReader
		loaded.VaultProjectionAuthority = projection
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, effectReader.Close())
		}
	}()
	wal, err := config.LoadWAL()
	if err != nil {
		return nil, nil, fmt.Errorf("configure WAL authority: %w", err)
	}
	var planner service.AssignmentPlanAuthority
	var statusEvidence statusevidence.Authority
	var evidence *effectreadback.Client
	defer func() {
		if err != nil {
			evidence.Close()
		}
	}()
	if !loaded.EmptyControllerCatalog {
		var plans *effectreadback.AssignmentPlanner
		evidence, plans, err = config.LoadEffectAuthorities(ctx, loaded.Controllers, loaded.PrivateKaname.ServiceAccountClients)
		if err != nil {
			return nil, nil, fmt.Errorf("configure effect evidence: %w", err)
		}
		planner = plans
		statusEvidence, err = config.loadKubernetesStatusReadback(evidence, tasks)
		if err != nil {
			return nil, nil, fmt.Errorf("configure Kubernetes status readback: %w", err)
		}
		statusEvidence, err = config.loadInitialWorkloadStatusReadback(statusEvidence, projection)
		if err != nil {
			return nil, nil, fmt.Errorf("configure initial workload status readback: %w", err)
		}
	}
	loaded.ReferenceOwners, err = config.loadReferenceOwners()
	if err != nil {
		return nil, nil, err
	}
	vaultAuthority := apiruntime.VaultAuthorities{Model: owners.Vault.Model, Exchange: owners.Vault.Exchange}
	if loaded.Vault.Protected != nil {
		vaultAuthority.Projection, vaultAuthority.Route, err = config.loadProtectedVaultAuthorities(loaded, effectPeer.TLS)
	} else {
		vaultAuthority.Roles, err = config.loadVaultRoleOwner()
	}
	if err != nil {
		return nil, nil, fmt.Errorf("configure Vault authorities: %w", err)
	}
	scoped, guards, projectionMetadata, closeScoped, err := config.loadScopedObservation(ctx, loaded)
	if err != nil {
		return nil, nil, fmt.Errorf("configure scoped workload observation: %w", err)
	}
	loaded.ScopedObservationSlots = scoped
	loaded.ScopedObservationGuards = guards
	loaded.ProjectionMetadataSlots = projectionMetadata
	defer func() {
		if err != nil {
			err = errors.Join(err, closeScoped())
		}
	}()
	manifests, err := config.LoadRegistry()
	if err != nil {
		return nil, nil, fmt.Errorf("configure manifest authority: %w", err)
	}
	runtime, err := apiruntime.New(ctx, loaded, apiruntime.Authorities{
		WAL: wal, Manifests: manifests, StatusEvidence: statusEvidence,
		KanameRegistration: owners.KanameRegistration,
		Registration:       owners.Registration, Reservations: owners.Reservations,
		RegistrationFacts: owners.RegistrationFacts, VaultRegistration: owners.VaultRegistration,
		Assignments: planner, Vault: vaultAuthority,
	})
	if err != nil {
		manifests.Close()
		return nil, nil, err
	}
	return runtime, func() error {
		defer loaded.DatabaseMigration.Close()
		defer manifests.Close()
		defer evidence.Close()
		err := errors.Join(runtime.Close(), effectReader.Close(), closeScoped())
		if tasks != nil {
			err = errors.Join(err, tasks.Close())
		}
		if closeKaname != nil {
			err = errors.Join(err, closeKaname())
		}
		if closeLogin != nil {
			err = errors.Join(err, closeLogin())
		}
		return err
	}, nil
}
