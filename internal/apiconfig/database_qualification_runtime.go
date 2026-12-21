// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// AssignmentDatabaseQualificationReadConfig supplies each role with its
// independently enrolled live read authorities. SQL selects the certificate
// login through the native scope directory. An external provider can supply
// its own scoped Database callback. The capture controller observes SQL
// grants and RLS. Both readers confirm their own snapshots through WAL.
type AssignmentDatabaseQualificationReadConfig struct {
	published *cnpgIssuerObservations
	CNPG      *AssignmentDatabaseCNPG
	Registry  dborderbridge.InstallationRegistry
	// ReadTarget is the installation's independently authorized, scoped API
	// reader. A controller using its existing target transport sets Registry.Targets instead.
	ReadTarget       func(context.Context, dborderowner.Scope) (*ioriv1.ControllerTarget, error)
	Database         func(context.Context, dborderowner.Scope) (*pgxpool.Config, error)
	SQL              *AssignmentDatabaseQualificationSQLConfig
	Migration        *dborderbridge.CNPGQualificationMigrationConfig
	WAL              store.WALAuthority
	CapturePublicKey ed25519.PublicKey
	Timeout          time.Duration
}

func (r AssignmentDatabaseQualificationReadConfig) prepare() (AssignmentDatabaseQualificationReadConfig, error) {
	var none AssignmentDatabaseQualificationReadConfig
	reg := r.Registry
	if !r.validObservationSource() || (r.Database == nil) == (r.SQL == nil) || r.WAL == nil || (reg.Targets == nil) == (r.ReadTarget == nil) ||
		!jwsv1.ValidID(reg.InstallationID) ||
		!jwsv1.ValidID(reg.ControllerID) || !jwsv1.ValidID(reg.HomeAccountID) || !jwsv1.ValidID(reg.ClusterID) ||
		reg.VaultAudience == "" || r.Timeout <= 0 || r.Timeout > qualificationMaxTimeout {
		return none, dborderowner.ErrInvalid
	}
	if _, err := qualificationKeyPin(r.CapturePublicKey); err != nil || r.CapturePublicKey.Equal(r.CNPG.approvalKey) {
		return none, dborderowner.ErrInvalid
	}
	if cluster := r.CNPG.file.Kubernetes.ClusterID; cluster != "" && cluster != reg.ClusterID {
		return none, dborderowner.ErrDenied
	}
	if reg.Targets != nil {
		if controller, home := reg.Targets.BoundController(); controller != reg.ControllerID || home != reg.HomeAccountID {
			return none, dborderowner.ErrDenied
		}
	}
	if r.SQL != nil {
		if !r.SQL.valid() {
			return none, dborderowner.ErrInvalid
		}
		sql := *r.SQL
		r.SQL = &sql
	}
	if r.Migration != nil {
		migration := *r.Migration
		if migration.ReadClientSecret == nil {
			return none, dborderowner.ErrInvalid
		}
		r.Migration = &migration
	}
	r.CapturePublicKey = bytes.Clone(r.CapturePublicKey)
	r.Registry.Workload.RequiredPlatforms = slices.Clone(reg.Workload.RequiredPlatforms)
	return r, nil
}

// The proxy receives only published observations. Writer and capture keep
// their independent local readers, including the temporary metadata grants.
type cnpgIssuerObservations struct {
	profile readInstalledCNPGProfile
	order   cnpgKindOrderObservations
}

type qualificationObservations struct {
	read            dborderbridge.ReadCNPGQualificationProfile
	server          func(context.Context, dbordereffect.CNPGOrderPlanProfile, dborderowner.EffectOrder) (string, error)
	publishedServer func(context.Context, dbordereffect.CNPGOrderPlanProfile, dborderowner.EffectOrder, dborderowner.QualificationOrder) (string, error)
	migration       func() (dbordereffect.ReadCNPGMigrationNativeObservation, error)
}

func (r AssignmentDatabaseQualificationReadConfig) validObservationSource() bool {
	if r.CNPG == nil {
		return false
	}
	source := r.published
	if r.CNPG.file.Mode == assignmentCNPGNativeMode {
		return source == nil
	}
	return r.CNPG.file.validPublishedProfile() && r.Migration == nil && source != nil &&
		source.profile != nil && source.order.server != nil && source.order.migration != nil
}

func (r AssignmentDatabaseQualificationReadConfig) observations(ns dbordereffect.NamespaceTarget) (qualificationObservations, error) {
	if !r.validObservationSource() {
		return qualificationObservations{}, dborderowner.ErrDenied
	}
	if source := r.published; source != nil {
		return qualificationObservations{read: func(ctx context.Context) (dbordereffect.CNPGOrderPlanProfile, error) {
			profile, until, err := source.profile(ctx, ns)
			if err != nil {
				return dbordereffect.CNPGOrderPlanProfile{}, err
			}
			if ctx.Err() != nil || !time.Now().Before(until) || profile.Namespace != ns {
				return dbordereffect.CNPGOrderPlanProfile{}, dborderowner.ErrUnavailable
			}
			return profile, nil
		}, publishedServer: source.order.server, migration: func() (dbordereffect.ReadCNPGMigrationNativeObservation, error) {
			if r.CNPG.file.Migration == nil {
				return nil, dborderowner.ErrDenied
			}
			return source.order.migration, nil
		}}, nil
	}
	profiles, err := r.CNPG.qualificationReader(ns)
	if err != nil {
		return qualificationObservations{}, err
	}
	return qualificationObservations{read: profiles.Read, server: profiles.ReadServerTLSSecretUID,
		migration: func() (dbordereffect.ReadCNPGMigrationNativeObservation, error) {
			if r.Migration != nil {
				return profiles.MigrationReader(*r.Migration)
			}
			return r.CNPG.migrationObservation(profiles)
		}}, nil
}

func (r AssignmentDatabaseQualificationReadConfig) scopeRegistry(ctx context.Context, order dborderowner.EffectOrder) (dborderbridge.InstallationRegistry, error) {
	reg := r.Registry
	if !validCNPGQualificationOrder(reg.InstallationID, order) || order.Key.Scope.Address.AccountID == reg.HomeAccountID {
		return dborderbridge.InstallationRegistry{}, dborderowner.ErrDenied
	}
	scope := order.Key.Scope
	if r.ReadTarget != nil {
		reg.Targets = databaseScopeTarget(reg, scope, r.ReadTarget)
	}
	if _, err := reg.ReadTarget(ctx, scope); err != nil {
		return dborderbridge.InstallationRegistry{}, err
	}
	return reg, nil
}

func (r AssignmentDatabaseQualificationReadConfig) renderer(ns dbordereffect.NamespaceTarget, profile dbordereffect.CNPGOrderPlanProfile,
	observations qualificationObservations) (*dbordereffect.CNPGOrderPlanRenderer, error) {
	var err error
	if profile.Namespace != ns || profile.Writer.Username != "system:serviceaccount:prt-iori:iori-controller" {
		return nil, dborderowner.ErrDenied
	}
	plan := dbordereffect.CNPGOrderPlanConfig{Profile: profile, ApprovedDirectory: r.CNPG.file.ApprovedDirectory,
		OpenJournal: r.CNPG.openJournal, ApprovalKey: r.CNPG.approvalKey}
	if profile.MigrationBootstrap {
		plan.ReadMigration, err = observations.migration()
		if err != nil {
			return nil, err
		}
	} else if r.Migration != nil || r.published != nil && r.CNPG.file.Migration != nil {
		return nil, dborderowner.ErrDenied
	}
	return dbordereffect.NewCNPGOrderPlanRenderer(plan)
}

func (r AssignmentDatabaseQualificationReadConfig) openState(ctx context.Context, reg dborderbridge.InstallationRegistry,
	ns dbordereffect.NamespaceTarget, observations qualificationObservations) (*dborderbridge.CNPGQualificationStateReader, error) {
	var err error
	scope := ns.Scope
	stateConfig := dborderbridge.CNPGQualificationStateConfig{
		Namespace: ns, ControllerID: reg.ControllerID, ControllerHomeAccountID: reg.HomeAccountID,
		InstallationWorkload: reg.Workload, Targets: reg.Targets, ReadProfile: observations.read,
		ReadServerTLSSecretUID: observations.server, PublishedServerTLS: observations.publishedServer,
	}
	var database *pgxpool.Config
	if r.SQL == nil {
		database, err = r.Database(ctx, scope)
		if err != nil {
			return nil, dborderowner.ErrUnavailable
		}
	} else {
		var binding dborderbridge.InstallationScopeBinding
		database, binding, err = r.SQL.open(ctx, reg, scope, r.WAL)
		if err == nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, binding.ExpiresAt)
			defer cancel()
			stateConfig.ValidUntil = binding.ExpiresAt
			stateConfig.ConfirmAssignment = func(read context.Context) error {
				_, err := reg.ReadBoundTarget(read, binding)
				return err
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if database == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return dborderbridge.OpenCNPGQualificationState(ctx, database, r.WAL, stateConfig)
}

func (r AssignmentDatabaseQualificationReadConfig) open(ctx context.Context, order dborderowner.EffectOrder,
) (*dbordereffect.CNPGOrderPlanRenderer, *dborderbridge.CNPGQualificationStateReader, error) {
	reg, err := r.scopeRegistry(ctx, order)
	if err != nil {
		return nil, nil, err
	}
	ns := r.CNPG.namespace(order.Key.Scope, reg.ClusterID)
	observations, err := r.observations(ns)
	if err != nil {
		return nil, nil, err
	}
	profile, err := observations.read(ctx)
	if err != nil {
		return nil, nil, err
	}
	renderer, err := r.renderer(ns, profile, observations)
	if err != nil {
		return nil, nil, err
	}
	state, err := r.openState(ctx, reg, ns, observations)
	if err != nil {
		return nil, nil, err
	}
	return renderer, state, nil
}

// Material grants never issue a TLS read inside their authorization read.
// Build and validate the renderer against the very same live profile used
// for the scoped order, avoiding a second multi-object Kubernetes scan.
func (r AssignmentDatabaseQualificationReadConfig) materialState(ctx context.Context, order dborderowner.EffectOrder) (
	*dborderbridge.CNPGQualificationStateReader, *dborderbridge.CNPGQualificationProfileReader, error) {
	if r.CNPG == nil || r.CNPG.file.Mode != assignmentCNPGNativeMode || r.published != nil || r.Migration != nil {
		return nil, nil, dborderowner.ErrDenied
	}
	reg, err := r.scopeRegistry(ctx, order)
	if err != nil {
		return nil, nil, err
	}
	ns := r.CNPG.namespace(order.Key.Scope, reg.ClusterID)
	reader, err := r.CNPG.qualificationReader(ns)
	if err != nil {
		return nil, nil, err
	}
	observations := qualificationObservations{migration: func() (dbordereffect.ReadCNPGMigrationNativeObservation, error) {
		return r.CNPG.migrationObservation(reader)
	}}
	observations.read = func(ctx context.Context) (dbordereffect.CNPGOrderPlanProfile, error) {
		profile, err := reader.Read(ctx)
		if err == nil {
			_, err = r.renderer(ns, profile, observations)
		}
		if err != nil {
			return dbordereffect.CNPGOrderPlanProfile{}, err
		}
		return profile, nil
	}
	state, err := r.openState(ctx, reg, ns, observations)
	if err != nil {
		reader.CloseIdleConnections()
		return nil, nil, err
	}
	return state, reader, nil
}

// A read-only installation authority accepts the exact four IDs. Keep that
// scope fixed when adapting it to the controller target interface.
type qualificationScopeTarget struct {
	scope                   dborderowner.Scope
	controllerID, accountID string
	read                    func(context.Context, dborderowner.Scope) (*ioriv1.ControllerTarget, error)
}

func databaseScopeTarget(reg dborderbridge.InstallationRegistry, scope dborderowner.Scope,
	read func(context.Context, dborderowner.Scope) (*ioriv1.ControllerTarget, error),
) dborderbridge.TargetReader {
	return qualificationScopeTarget{scope: scope, controllerID: reg.ControllerID, accountID: reg.HomeAccountID, read: read}
}

func (t qualificationScopeTarget) BoundController() (string, string) {
	return t.controllerID, t.accountID
}

func (t qualificationScopeTarget) GetTarget(ctx context.Context, environmentID string) (*ioriv1.ControllerTarget, error) {
	if ctx == nil || ctx.Err() != nil || t.read == nil {
		return nil, dborderowner.ErrUnavailable
	}
	if environmentID != t.scope.Address.EnvironmentID {
		return nil, dborderowner.ErrDenied
	}
	return t.read(ctx, t.scope)
}

// AssignmentDatabaseQualificationIssuerConfig enrolls the approval signer
// with independent native capture and a pinned caller on an existing listener.
type AssignmentDatabaseQualificationIssuerConfig struct {
	Read             AssignmentDatabaseQualificationReadConfig
	Caller           AssignmentDatabaseQualificationPeer
	ApprovalSeedFile string
	Capture          *AssignmentDatabaseQualificationCaptureClient
}

// OpenAssignmentDatabaseQualificationIssuer constructs the private issue
// handler. Mount it on AssignmentDatabaseQualificationIssuePath on a listener
// that verifies client certificates. The handler checks the exact client pin.
func OpenAssignmentDatabaseQualificationIssuer(cfg AssignmentDatabaseQualificationIssuerConfig) (http.Handler, error) {
	read, err := cfg.Read.prepare()
	if err != nil {
		return nil, err
	}
	if read.published == nil || cfg.Capture == nil || cfg.Capture.installation != read.Registry.InstallationID ||
		!read.CapturePublicKey.Equal(cfg.Capture.key) || cfg.Caller.URI == cfg.Capture.serverPeer.URI ||
		cfg.Caller.SPKISHA256 == cfg.Capture.serverPeer.SPKISHA256 {
		return nil, dborderowner.ErrDenied
	}
	key, err := qualificationSigningKey(read.CNPG, cfg.Caller, read.CNPG.approvalKey, cfg.ApprovalSeedFile)
	if err != nil {
		return nil, err
	}
	return newQualificationIssuerHandler(read.Registry.InstallationID, read.Timeout, cfg.Caller,
		func(ctx context.Context, order dborderowner.EffectOrder) (dbordereffect.CNPGQualifiedOrderApproval, error) {
			var none dbordereffect.CNPGQualifiedOrderApproval
			renderer, state, err := read.open(ctx, order)
			if err != nil {
				return none, err
			}
			defer state.Close()
			qualifier, err := dbordereffect.NewCNPGOrderPlanQualifier(dbordereffect.CNPGOrderPlanQualifierConfig{
				Renderer: renderer, Actor: read.CNPG.qualificationActor(), CaptureKey: read.CapturePublicKey,
				ApprovalKey: key, ReadState: state.Read, Capture: cfg.Capture.Capture,
			})
			if err != nil {
				return none, err
			}
			return qualifier.Qualify(ctx, order)
		}), nil
}

func newQualificationIssuerHandler(installation string, budget time.Duration, caller AssignmentDatabaseQualificationPeer,
	issue func(context.Context, dborderowner.EffectOrder) (dbordereffect.CNPGQualifiedOrderApproval, error),
) http.Handler {
	return qualificationOwnerHandler(AssignmentDatabaseQualificationIssuePath, qualificationIssueRequestLimit, budget, caller,
		func(ctx context.Context, raw []byte) ([]byte, error) {
			var request qualificationIssueRequest
			if !decodeDatabaseOwnerPacket(raw, &request) || request.Version != 1 {
				return nil, dborderowner.ErrInvalid
			}
			if !validCNPGQualificationOrder(installation, request.Order) {
				return nil, dborderowner.ErrDenied
			}
			result, err := issue(ctx, request.Order)
			if err != nil {
				return nil, err
			}
			return dbordereffect.EncodeCNPGQualifiedOrderApproval(result)
		})
}

// AssignmentDatabaseQualificationCaptureConfig belongs to the independent
// collector. ReadAudit supplies the authenticated complete native audit
// window. DryRunTokenFile is the already authorized qualifier credential.
type AssignmentDatabaseQualificationCaptureConfig struct {
	Read            AssignmentDatabaseQualificationReadConfig
	Caller          AssignmentDatabaseQualificationPeer
	CaptureSeedFile string
	DryRunTokenFile string
	ReadAudit       dbordereffect.ReadCNPGQualificationAudit
}

// OpenAssignmentDatabaseQualificationCapture constructs the protected
// dry-run handler for AssignmentDatabaseQualificationCapturePath.
func OpenAssignmentDatabaseQualificationCapture(cfg AssignmentDatabaseQualificationCaptureConfig) (http.Handler, error) {
	capture, err := openAssignmentDatabaseQualificationCapture(cfg, false)
	if err != nil {
		return nil, err
	}
	return newQualificationCaptureHandler(cfg.Read.Registry.InstallationID, cfg.Read.Timeout, cfg.Caller, capture), nil
}

func openAssignmentDatabaseQualificationCapture(cfg AssignmentDatabaseQualificationCaptureConfig, installed bool) (dbordereffect.CaptureCNPGQualificationDryRun, error) {
	read, err := cfg.Read.prepare()
	if err != nil {
		return nil, err
	}
	kube := read.CNPG.file.Kubernetes
	if read.CNPG.file.Mode != assignmentCNPGNativeMode || cfg.ReadAudit == nil ||
		!distinctAssignmentDatabaseFiles([]string{kube.TokenFile, kube.CAFile, read.CNPG.file.ApprovalPublicKeyFile,
			databaseControllerMount + "token", databaseControllerMount + "effect-token",
			databaseControllerMount + "deployment-token", databaseControllerMount + "identity-token"},
			cfg.DryRunTokenFile, cfg.CaptureSeedFile) {
		return nil, dborderowner.ErrInvalid
	}
	key, err := qualificationSigningKey(read.CNPG, cfg.Caller, read.CapturePublicKey, cfg.CaptureSeedFile)
	if err != nil {
		return nil, err
	}
	token := effectTokenFile(cfg.DryRunTokenFile, true)
	return func(ctx context.Context, request dbordereffect.CNPGQualificationRequest, draft []byte) (dbordereffect.SignedCNPGQualificationCapture, error) {
		var none dbordereffect.SignedCNPGQualificationCapture
		actor := read.CNPG.qualificationActor()
		if request.Actor != actor || request.Target.NamespaceTarget != read.CNPG.namespace(request.Order.Key.Scope, read.Registry.ClusterID) {
			return none, dborderowner.ErrDenied
		}
		renderer, state, err := read.open(ctx, request.Order)
		if err != nil {
			return none, err
		}
		defer state.Close()
		roots, err := LoadRoots(kube.CAFile)
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		collector, err := dbordereffect.NewCNPGQualificationCollector(dbordereffect.CNPGQualificationCollectorConfig{
			Origin: kube.Origin, CAFile: kube.CAFile, RootCAs: roots, ServerSPKISHA256: read.CNPG.serverPin, Timeout: kube.Timeout.Value(),
			Renderer: renderer, Actor: actor, SigningKey: key, ReadState: state.Read, ReadAudit: cfg.ReadAudit,
			Credentials: func(ctx context.Context, target dbordereffect.NamespaceTarget, writer dbordereffect.WriterIdentity) (string, error) {
				if target != request.Target.NamespaceTarget || writer != actor {
					return "", dborderowner.ErrDenied
				}
				return token(ctx)
			},
		})
		if err != nil {
			return none, err
		}
		if installed {
			return collector.CaptureInstalled(ctx, request)
		}
		return collector.Capture(ctx, request, draft)
	}, nil
}

func newQualificationCaptureHandler(installation string, budget time.Duration, caller AssignmentDatabaseQualificationPeer,
	capture dbordereffect.CaptureCNPGQualificationDryRun,
) http.Handler {
	return qualificationOwnerHandler(AssignmentDatabaseQualificationCapturePath, qualificationCaptureRequestLimit, budget, caller,
		func(ctx context.Context, raw []byte) ([]byte, error) {
			var request qualificationCaptureRequest
			if !decodeDatabaseOwnerPacket(raw, &request) || request.Version != 1 || len(request.Draft) == 0 {
				return nil, dborderowner.ErrInvalid
			}
			defer clear(request.Draft)
			if !validCNPGQualificationOrder(installation, request.Request.Order) || request.Request.RequestURI() == "" {
				return nil, dborderowner.ErrDenied
			}
			result, err := capture(ctx, request.Request, request.Draft)
			if err != nil {
				return nil, err
			}
			return json.Marshal(result)
		})
}

func qualificationSigningKey(cnpg *AssignmentDatabaseCNPG, peer AssignmentDatabaseQualificationPeer,
	key ed25519.PublicKey, path string,
) (ed25519.PrivateKey, error) {
	pin, err := qualificationKeyPin(key)
	kube := cnpg.file.Kubernetes
	if err != nil || !ownerhttp.ValidPeerURI(peer.URI) || peer.SPKISHA256 == ([sha256.Size]byte{}) ||
		!distinctAssignmentDatabaseFiles([]string{cnpg.file.ApprovalPublicKeyFile, kube.CAFile, kube.TokenFile}, path) {
		return nil, dborderowner.ErrInvalid
	}
	if pin == peer.SPKISHA256 || pin == cnpg.serverPin {
		return nil, dborderowner.ErrDenied
	}
	private, err := loadEd25519SigningKey(path, true)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if !key.Equal(private.Public()) {
		clear(private)
		return nil, dborderowner.ErrDenied
	}
	return private, nil
}

// AssignmentDatabaseQualificationInstaller uses only the issued artifact,
// public keys and independent WAL, target and Kubernetes reads.
type AssignmentDatabaseQualificationInstaller struct {
	read   AssignmentDatabaseQualificationReadConfig
	issuer *AssignmentDatabaseQualificationClient
}

func NewAssignmentDatabaseQualificationInstaller(cfg AssignmentDatabaseQualificationReadConfig,
	issuer *AssignmentDatabaseQualificationClient,
) (*AssignmentDatabaseQualificationInstaller, error) {
	read, err := cfg.prepare()
	if err != nil {
		return nil, err
	}
	if read.CNPG.file.Mode != assignmentCNPGNativeMode || issuer == nil || issuer.installation != read.Registry.InstallationID || !issuer.approvalKey.Equal(read.CNPG.approvalKey) {
		return nil, dborderowner.ErrDenied
	}
	return &AssignmentDatabaseQualificationInstaller{read: read, issuer: issuer}, nil
}

// Ensure installs qualification after the caller's durable order admission
// and before any native effect can freeze the plan.
func (i *AssignmentDatabaseQualificationInstaller) Ensure(ctx context.Context, order dborderowner.EffectOrder) error {
	if i == nil || ctx == nil {
		return dborderowner.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, i.read.Timeout)
	defer cancel()
	renderer, state, err := i.read.open(ctx, order)
	if err != nil {
		return fmt.Errorf("open assigned database qualification installer: %w", err)
	}
	defer state.Close()
	installer, err := dbordereffect.NewCNPGOrderPlanInstaller(dbordereffect.CNPGOrderPlanInstallerConfig{
		Renderer: renderer, Actor: i.read.CNPG.qualificationActor(), CaptureKey: i.read.CapturePublicKey, ReadState: state.Read,
	})
	if err != nil {
		return err
	}
	return installer.Ensure(ctx, order, i.issuer.Issue)
}
