// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	cnpgkube "github.com/PRO-Robotech/iori/internal/cnpgmetrics/kube"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

// NativeOwnerConfig supplies the external provider's enrolled authorities for
// one Environment. The owner opens the scoped registry and its effect fence,
// then binds the Kubernetes webhook, CNPG and OpenBao ports to that same
// journal. The caller owns TLS listeners and the controller target connection.
type NativeOwnerConfig struct {
	Database      *pgxpool.Config
	Registry      dborderowner.Config
	WAL           store.WALAuthority
	Proof         NativeProofAuthorities
	EffectSigning *NativeEffectSigningConfig
	MaxPermit     time.Duration
	ControllerID  string
	// ControllerHomeAccountID and InstallationWorkload enable discovery from
	// the enrolled installation controller. Registry.Scope remains the tenant.
	ControllerHomeAccountID string
	InstallationWorkload    InstallationWorkloadTarget
	Targets                 TargetReader
	Admission               AdmissionAuthority
	CNPG                    NativeCNPGAuthorities
	OpenBao                 NativeOpenBaoAuthorities
	SignPublication         func(context.Context, dborderowner.NativeEffectAttestation) ([]byte, error)
}

type NativeProofAuthorities struct {
	Audience string
	Keys     map[dborderproof.Role]dborderproof.VerificationKey
	Checks   dborderproof.Checks
}

type NativeCNPGAuthorities struct {
	TenantMetrics            bool
	ReadCNPGMetricsOwnership func(context.Context, cnpgkube.Target) (contract.Ownership, error)
	ReadCNPGLogsOwnership    func(context.Context, cnpgkube.Target) (contract.Ownership, error)
	Writer                   dbordereffect.CNPGCreateClientConfig
	Guard                    *dbordereffect.CNPGWriterGuard
	Admission                dbordereffect.Config
	Observer                 dbordereffect.CNPGCreateObserverConfig
	Plan                     dbordereffect.CNPGOrderPlanConfig
	PrepareQualification     func(context.Context, dborderowner.EffectOrder) error
	SignOutcome              dbordereffect.SignCNPGOutcome
	SignResources            dbordereffect.SignCNPGResources
}

type NativeOpenBaoAuthorities struct {
	Broker                  dbordereffect.OpenBaoBrokerConfig
	NativeIssuer            dbordereffect.OpenBaoBindingNativeIssuerConfig
	Enrollment              dbordereffect.OpenBaoBindingEnrollmentReaderConfig
	InitialWriteTimeout     time.Duration
	Material                dbordereffect.CNPGMaterialConfig
	Current                 dbordereffect.OpenBaoCurrentConfig
	Observer                dbordereffect.OpenBaoBindingObserverConfig
	IssuanceSigningKey      ed25519.PrivateKey
	IssuanceVerificationKey ed25519.PublicKey
	ConfirmAuditEnrollment  func(context.Context, dbordereffect.OpenBaoBindingEnrollmentReadback) (time.Time, error)
	SignOutcome             func(context.Context, dbordereffect.OpenBaoBindingObservation) ([]byte, error)
	ConfirmPublishedBinding dbordereffect.ConfirmCNPGPublishedBinding
}

// NativeOwner exposes protected write-side entry points. The metadata listener
// uses a separately opened MetadataReader and its own mTLS profile.
type NativeOwner struct {
	Coordinator        *Coordinator
	Admission          http.Handler
	registry           *dborderowner.Store
	tenantObservations *nativeTenantObservationSource
}

func (o *NativeOwner) Close() { o.registry.Close() }

func OpenNativeOwner(ctx context.Context, config NativeOwnerConfig) (*NativeOwner, error) {
	cnpg := NativeCNPGOwnerConfig{
		Database: config.Database, Registry: config.Registry, WAL: config.WAL, Proof: config.Proof,
		MaxPermit: config.MaxPermit, ControllerID: config.ControllerID, ControllerHomeAccountID: config.ControllerHomeAccountID,
		InstallationWorkload: config.InstallationWorkload, Targets: config.Targets, CNPG: config.CNPG,
		OpenBaoPlan: config.OpenBao.Broker.BindingPlanConfig(),
	}
	if !cnpg.matchesRegistry() || config.OpenBao.Material.Namespace != config.CNPG.Writer.Namespace {
		return nil, dborderowner.ErrDenied
	}
	signingKey, publicKey := config.OpenBao.IssuanceSigningKey, config.OpenBao.IssuanceVerificationKey
	if len(signingKey) != ed25519.PrivateKeySize || !publicKey.Equal(signingKey.Public()) {
		return nil, dborderowner.ErrInvalid
	}
	plan, err := cnpg.buildPlan()
	if err != nil {
		return nil, err
	}
	signing, err := configureNativeEffectSigning(ctx, &config, cnpg.proofSettings())
	if err != nil {
		return nil, err
	}
	cnpg.CNPG, cnpg.Proof = config.CNPG, config.Proof
	if config.SignPublication == nil {
		return nil, dborderowner.ErrInvalid
	}
	proof, err := cnpg.proofVerifier(true)
	if err != nil {
		return nil, err
	}
	var issuance func(context.Context, dborderowner.BindingIssuance, []byte) (bool, error)
	if config.Registry.EnvironmentScoped {
		issuance, err = dbordereffect.NewScopedOpenBaoBindingIssuanceVerifier(config.Registry.Scope, config.OpenBao.NativeIssuer.Audit,
			config.OpenBao.Enrollment.Generation, publicKey)
	} else {
		issuance, err = dbordereffect.NewOpenBaoBindingIssuanceVerifier(config.OpenBao.NativeIssuer.Audit, publicKey)
	}
	if err != nil {
		return nil, err
	}
	ports, err := cnpg.open(ctx, plan, proof, issuance)
	if err != nil {
		return nil, err
	}
	runtime, err := openNativeOwner(config, ports, plan, signing)
	if err != nil {
		ports.registry.Close()
		return nil, err
	}
	return runtime, nil
}

func (config NativeOwnerConfig) coordinatorConfig() Config {
	owner := config.Registry
	return Config{
		Scope: owner.Scope, ControllerID: config.ControllerID, ControllerHomeAccountID: config.ControllerHomeAccountID,
		InstallationWorkload: config.InstallationWorkload, ClusterID: owner.ClusterID, NamespaceUID: owner.NamespaceUID,
		Vault: owner.Vault, EnvironmentScoped: owner.EnvironmentScoped, Targets: config.Targets, Admission: config.Admission,
	}
}

func openNativeOwner(config NativeOwnerConfig, ports *nativeCNPGPorts, plan *NativePlan, signing *nativeEffectSigning) (*NativeOwner, error) {
	registry, fence := ports.registry, ports.fence
	var checks *nativeEffectChecks
	if signing != nil {
		checks = &signing.checks
		checks.bindCNPG(ports, plan)
	}
	baoConfig := config.OpenBao
	readMaterial, err := plan.MaterialReader(NativePlanJournal{ReadOrder: registry.Find, ReadFrozenPlan: fence.FindFrozenPlan})
	if err != nil {
		return nil, err
	}
	baoConfig.Material.ReadOrder = readMaterial
	bao, err := openNativeOpenBao(baoConfig, config.Registry, registry, fence, plan, checks)
	if err != nil {
		return nil, err
	}
	effects, err := NewNativeEffectAuthority(NativeEffectConfig{
		Resources: ports.reconciler, Binding: bao, Registry: ports.effectsRegistry, EnvironmentScoped: config.Registry.EnvironmentScoped,
		SignPublication: config.SignPublication,
	})
	if err != nil {
		return nil, err
	}
	coordinatorConfig := config.coordinatorConfig()
	coordinatorConfig.Registry, coordinatorConfig.Effects = ports.effectsRegistry, effects
	coordinator, err := NewAdmittedOrderCoordinator(coordinatorConfig)
	if err != nil {
		return nil, err
	}
	owner := &NativeOwner{Coordinator: coordinator, Admission: ports.admission, registry: registry}
	if config.CNPG.TenantMetrics || config.CNPG.ReadCNPGLogsOwnership != nil {
		owner.tenantObservations = &nativeTenantObservationSource{target: coordinator.target, clusterID: config.Registry.ClusterID,
			namespaceUID: config.Registry.NamespaceUID, readStatus: registry.ReadProviderOrderStatus,
			resolvePlan: plan.load, readCluster: config.CNPG.Observer.ReadItem, readLogs: config.CNPG.ReadCNPGLogsOwnership}
	}
	return owner, nil
}

func openNativeCNPG(cfg NativeCNPGAuthorities, fence *dborderowner.EffectFence, plan *NativePlan,
	resolveTarget dbordereffect.ResolveCreatePlan,
) (*dbordereffect.CNPGReconciler, *dbordereffect.CNPGCreateObserver, http.Handler, error) {
	admission := cfg.Admission
	admission.VerifyNamespace, admission.ResolvePlan = cfg.Writer.VerifyNamespace, resolveTarget
	admission.Consume = func(ctx context.Context, claim dbordereffect.CreateClaim, signed dbordereffect.SignedCreatePermit) (dborderowner.EffectDispatch, error) {
		return fence.Consume(ctx, signed.Permit, claim.Request, signed.Proof)
	}
	handler, err := dbordereffect.New(admission)
	if err != nil {
		return nil, nil, nil, err
	}
	writerCfg, observerCfg := cfg.Writer, cfg.Observer
	writerCfg.ConfirmGuard = cfg.Guard.Confirm
	writerCfg.Reserve, writerCfg.Retire = fence.ReserveCNPGCreate, fence.RetireCNPGCreate
	observerCfg.ReadDispatch = fence.Find
	writerCfg.ResolvePlan, observerCfg.ResolvePlan = resolveTarget, resolveTarget
	writer, err := dbordereffect.NewCNPGCreateClient(writerCfg)
	if err != nil {
		return nil, nil, nil, err
	}
	observer, err := dbordereffect.NewCNPGCreateObserver(observerCfg)
	if err != nil {
		return nil, nil, nil, err
	}
	reconciler, err := dbordereffect.NewCNPGReconciler(dbordereffect.CNPGReconcilerConfig{Writer: writer, Observer: observer, Journal: fence,
		ResolveObjects: plan.ResolveObjects, PrepareQualification: cfg.PrepareQualification,
		SignOutcome: cfg.SignOutcome, SignResources: cfg.SignResources})
	return reconciler, observer, handler, err
}

func openNativeOpenBao(cfg NativeOpenBaoAuthorities, owner dborderowner.Config, registry *dborderowner.Store,
	fence *dborderowner.EffectFence, plan *NativePlan, checks *nativeEffectChecks,
) (*dbordereffect.OpenBaoBindingReconciler, error) {
	brokerCfg, audit := cfg.Broker, cfg.NativeIssuer.Audit
	cfg.Enrollment.EnvironmentScoped = owner.EnvironmentScoped
	if cfg.ConfirmAuditEnrollment == nil || brokerCfg.SignPermit == nil {
		return nil, dborderowner.ErrInvalid
	}
	if brokerCfg.Scope != owner.Scope || brokerCfg.Vault != owner.Vault || brokerCfg.VaultPathPrefix != owner.VaultPathPrefix ||
		cfg.NativeIssuer.Scope != owner.Scope || cfg.NativeIssuer.VaultPathPrefix != owner.VaultPathPrefix ||
		cfg.Enrollment.Scope != owner.Scope || cfg.Enrollment.VaultPathPrefix != owner.VaultPathPrefix ||
		cfg.Enrollment.Audit != audit || cfg.Observer.Audit != audit || cfg.Current.Audit != audit ||
		audit != brokerCfg.AuditClock.Source || audit.Vault != owner.Vault ||
		cfg.NativeIssuer.ServerSPKISHA256 != brokerCfg.ServerSPKISHA256 || cfg.Enrollment.ServerSPKISHA256 != brokerCfg.ServerSPKISHA256 {
		return nil, dborderowner.ErrDenied
	}
	material, err := dbordereffect.NewCNPGMaterialAuthority(cfg.Material)
	if err != nil {
		return nil, err
	}
	nativeIssuer, err := openNativeIssuer(cfg, registry, fence, &brokerCfg)
	if err != nil {
		return nil, err
	}
	brokerCfg.Fence, brokerCfg.ExpectedBinding, brokerCfg.CurrentPlan = fence, registry.ExpectedBinding, plan.CurrentPlan
	brokerCfg.IssueCredential = nativeIssuer.IssueCredential
	var broker *dbordereffect.OpenBaoBroker
	signPermit := brokerCfg.SignPermit
	brokerCfg.SignPermit = func(ctx context.Context, claim dbordereffect.OpenBaoBindingClaim) (dbordereffect.SignedOpenBaoBindingPermit, error) {
		proof, err := material.VerifyClaim(ctx, broker, claim)
		if err != nil {
			return dbordereffect.SignedOpenBaoBindingPermit{}, err
		}
		return signBindingPermitUntil(ctx, claim, proof.ValidUntil, signPermit)
	}
	broker, err = dbordereffect.NewOpenBaoBroker(brokerCfg)
	if err != nil {
		return nil, err
	}
	observer, err := openNativeBindingObserver(cfg, registry, fence, material, nativeIssuer)
	if err != nil {
		return nil, err
	}
	if checks != nil {
		checks.observeBinding = observer.ObserveApplied
		checks.bindingMaterial = func(ctx context.Context, claim dbordereffect.OpenBaoBindingClaim) (dbordereffect.CNPGMaterialSourceProof, error) {
			return material.VerifyClaim(ctx, broker, claim)
		}
	}
	return dbordereffect.NewOpenBaoBindingReconciler(broker, material, observer, cfg.SignOutcome)
}

// The signing callback may use the request context to cap its permit. Check
// the result as well because the permit travels independently of that context.
func signBindingPermitUntil(
	ctx context.Context,
	claim dbordereffect.OpenBaoBindingClaim,
	validUntil time.Time,
	sign func(context.Context, dbordereffect.OpenBaoBindingClaim) (dbordereffect.SignedOpenBaoBindingPermit, error),
) (dbordereffect.SignedOpenBaoBindingPermit, error) {
	var empty dbordereffect.SignedOpenBaoBindingPermit
	ctx, cancel := context.WithDeadline(ctx, validUntil)
	defer cancel()
	if ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	signed, err := sign(ctx, claim)
	if err != nil {
		return empty, err
	}
	if ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	if signed.Permit.ExpiresAt.After(validUntil) {
		return empty, dborderowner.ErrDenied
	}
	return signed, nil
}

func openNativeIssuer(cfg NativeOpenBaoAuthorities, registry *dborderowner.Store,
	fence *dborderowner.EffectFence, broker *dbordereffect.OpenBaoBrokerConfig,
) (*dbordereffect.OpenBaoBindingIssuer, error) {
	readerCfg := cfg.Enrollment
	readerCfg.ExpectedBinding = registry.ExpectedBinding
	reader, err := dbordereffect.NewOpenBaoBindingEnrollmentReader(readerCfg)
	if err != nil {
		return nil, err
	}
	issueCfg := cfg.NativeIssuer
	issueCfg.EnvironmentScoped, issueCfg.Generation = readerCfg.EnvironmentScoped, readerCfg.Generation
	issueCfg.VerifyEnrollment = func(ctx context.Context, query dbordereffect.OpenBaoBindingIssuanceQuery) (dbordereffect.OpenBaoBindingNativeEnrollment, error) {
		readback, err := reader.ReadRolePolicyMount(ctx, query)
		if err != nil {
			return dbordereffect.OpenBaoBindingNativeEnrollment{}, err
		}
		auditUntil, err := cfg.ConfirmAuditEnrollment(ctx, readback)
		if err != nil || ctx.Err() != nil || !time.Now().Before(auditUntil) {
			return dbordereffect.OpenBaoBindingNativeEnrollment{}, dborderowner.ErrUnavailable
		}
		until := readback.Lease.ValidUntil
		if auditUntil.Before(until) {
			until = auditUntil
		}
		return dbordereffect.OpenBaoBindingNativeEnrollment{Query: query, Role: readback.Lease.Role, Policy: readback.Lease.Policy,
			ValidUntil: until, Enrollment: readback.Enrollment}, nil
	}
	if cfg.InitialWriteTimeout != 0 {
		if err := dbordereffect.BindOpenBaoInitialWrite(broker, &issueCfg, reader, cfg.Current.AttestSource, cfg.InitialWriteTimeout); err != nil {
			return nil, err
		}
	}
	native, err := dbordereffect.NewOpenBaoBindingNativeIssuer(issueCfg)
	if err != nil {
		return nil, err
	}
	return dbordereffect.NewOpenBaoBindingIssuer(dbordereffect.OpenBaoBindingIssuerConfig{Scope: issueCfg.Scope, Audit: issueCfg.Audit,
		VaultPathPrefix: issueCfg.VaultPathPrefix, Identity: cfg.Broker.Identity, EnvironmentScoped: issueCfg.EnvironmentScoped, Generation: issueCfg.Generation,
		FingerprintKeyID: cfg.Broker.FingerprintKeyID, SigningKey: cfg.IssuanceSigningKey,
		ExpectedBinding: registry.ExpectedBinding, Mint: native.Issue, Fence: fence})
}

func openNativeBindingObserver(cfg NativeOpenBaoAuthorities, registry *dborderowner.Store, fence *dborderowner.EffectFence,
	material *dbordereffect.CNPGMaterialAuthority, issuer *dbordereffect.OpenBaoBindingIssuer,
) (*dbordereffect.OpenBaoBindingObserver, error) {
	resolveFrozen := func(ctx context.Context, order dborderowner.EffectOrder) (dborderowner.EffectPlan, error) {
		result, err := fence.FindFrozenPlan(ctx, order)
		return result.Plan, err
	}
	current, observer := cfg.Current, cfg.Observer
	current.EnvironmentScoped, observer.EnvironmentScoped = cfg.Enrollment.EnvironmentScoped, cfg.Enrollment.EnvironmentScoped
	if current.Scope != cfg.Broker.Scope || current.VaultPathPrefix != cfg.Broker.VaultPathPrefix ||
		current.Broker != cfg.Broker.Identity || current.FingerprintKeyID != cfg.Broker.FingerprintKeyID ||
		current.FingerprintKey != cfg.Broker.FingerprintKey {
		return nil, dborderowner.ErrDenied
	}
	if current.AttestSource == nil {
		return nil, dborderowner.ErrInvalid
	}
	attest := current.AttestSource
	current.AttestSource = func(ctx context.Context, source dbordereffect.OpenBaoAuditSource) (dbordereffect.OpenBaoCurrentSource, error) {
		result, err := attest(ctx, source)
		if err != nil || ctx.Err() != nil {
			return dbordereffect.OpenBaoCurrentSource{}, safeError(err)
		}
		if result.Audit != source || result.ServerSPKI != cfg.Broker.ServerSPKISHA256 {
			return dbordereffect.OpenBaoCurrentSource{}, dborderowner.ErrDenied
		}
		return result, nil
	}
	current.ExpectedBinding, current.ResolvePlan, current.Material = registry.ExpectedBinding, resolveFrozen, material
	current.BindPublishedMaterial = cfg.ConfirmPublishedBinding != nil
	reader, err := dbordereffect.NewOpenBaoCurrentBindingReader(current)
	if err != nil {
		return nil, err
	}
	observer.ExpectedBinding, observer.ResolvePlan = registry.ExpectedBinding, resolveFrozen
	observer.ReadDispatch, observer.ReadIssuance, observer.ReadCurrent = fence.Find, issuer.ReadIssuance, reader
	return dbordereffect.NewOpenBaoBindingObserver(observer)
}
