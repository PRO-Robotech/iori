// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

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
	Database     *pgxpool.Config
	Registry     dborderowner.Config
	WAL          store.WALAuthority
	Proof        NativeProofAuthorities
	MaxPermit    time.Duration
	ControllerID string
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
	Writer        dbordereffect.CNPGCreateClientConfig
	Guard         *dbordereffect.CNPGWriterGuard
	Admission     dbordereffect.Config
	Observer      dbordereffect.CNPGCreateObserverConfig
	Plan          dbordereffect.CNPGOrderPlanConfig
	SignOutcome   dbordereffect.SignCNPGOutcome
	SignResources dbordereffect.SignCNPGResources
}

type NativeOpenBaoAuthorities struct {
	Broker                  dbordereffect.OpenBaoBrokerConfig
	NativeIssuer            dbordereffect.OpenBaoBindingNativeIssuerConfig
	Enrollment              dbordereffect.OpenBaoBindingEnrollmentReaderConfig
	Material                dbordereffect.CNPGMaterialConfig
	Current                 dbordereffect.OpenBaoCurrentConfig
	Observer                dbordereffect.OpenBaoBindingObserverConfig
	IssuanceSigningKey      ed25519.PrivateKey
	IssuanceVerificationKey ed25519.PublicKey
	ConfirmAuditEnrollment  func(context.Context, dbordereffect.OpenBaoBindingEnrollmentReadback) (time.Time, error)
	SignOutcome             func(context.Context, dbordereffect.OpenBaoBindingObservation) ([]byte, error)
}

// NativeOwner exposes protected write-side entry points. The metadata listener
// uses a separately opened MetadataReader and its own mTLS profile.
type NativeOwner struct {
	Coordinator *Coordinator
	Admission   http.Handler
	registry    *dborderowner.Store
}

func (o *NativeOwner) Close() { o.registry.Close() }

func OpenNativeOwner(ctx context.Context, config NativeOwnerConfig) (*NativeOwner, error) {
	owner := config.Registry
	ns := config.CNPG.Writer.Namespace
	if ns.Scope != owner.Scope || ns.ClusterID != owner.ClusterID || ns.NamespaceUID != owner.NamespaceUID ||
		config.CNPG.Admission.Namespace != ns || config.CNPG.Observer.Namespace != ns ||
		config.CNPG.Writer.Writer != config.CNPG.Admission.Writer || config.CNPG.Writer.Writer != config.CNPG.Observer.Writer ||
		config.OpenBao.Material.Namespace != ns {
		return nil, dborderowner.ErrDenied
	}
	signingKey, publicKey := config.OpenBao.IssuanceSigningKey, config.OpenBao.IssuanceVerificationKey
	if len(signingKey) != ed25519.PrivateKeySize || !publicKey.Equal(signingKey.Public()) {
		return nil, dborderowner.ErrInvalid
	}
	if !config.CNPG.Guard.CoversWriter(config.CNPG.Writer, config.CNPG.Observer.WebhookName) {
		return nil, dborderowner.ErrDenied
	}
	profile := config.CNPG.Plan.Profile
	if profile.Namespace != ns || profile.Writer != config.CNPG.Writer.Writer {
		return nil, dborderowner.ErrDenied
	}
	plan, err := NewNativePlan(NativePlanConfig{
		CNPG: config.CNPG.Plan, OpenBao: config.OpenBao.Broker.BindingPlanConfig(),
		Registry: owner,
	})
	if err != nil {
		return nil, err
	}
	proof, err := nativeProofVerifier(config)
	if err != nil {
		return nil, err
	}
	issuance, err := dbordereffect.NewOpenBaoBindingIssuanceVerifier(config.OpenBao.NativeIssuer.Audit, publicKey)
	if err != nil {
		return nil, err
	}
	owner.VerifyAdmission = proof.VerifyAdmission
	owner.VerifyResources = proof.VerifyResources
	owner.VerifyPublication = proof.VerifyPublication
	verifiers := dborderowner.EffectVerifiers{
		MaxPermitLifetime: config.MaxPermit, CurrentPlan: plan.CurrentPlan, VerifyPermit: proof.VerifyPermit,
		VerifyBindingIssuance: issuance, VerifyOutcome: proof.VerifyOutcome, VerifyClose: proof.VerifyClose,
	}
	if _, err := config.coordinatorConfig().bindTarget(); err != nil {
		return nil, err
	}
	registry, err := dborderowner.Open(ctx, config.Database, owner, config.WAL)
	if err != nil {
		return nil, err
	}
	runtime, err := openNativeOwner(ctx, config, registry, verifiers, proof.VerifyEffectCorrelation, plan)
	if err != nil {
		registry.Close()
		return nil, err
	}
	return runtime, nil
}

func (config NativeOwnerConfig) coordinatorConfig() Config {
	owner := config.Registry
	return Config{
		Scope: owner.Scope, ControllerID: config.ControllerID, ControllerHomeAccountID: config.ControllerHomeAccountID,
		InstallationWorkload: config.InstallationWorkload, ClusterID: owner.ClusterID, NamespaceUID: owner.NamespaceUID,
		Vault: owner.Vault, Targets: config.Targets, Admission: config.Admission,
	}
}

func nativeProofVerifier(config NativeOwnerConfig) (*dborderproof.Verifier, error) {
	if config.MaxPermit <= 0 || config.SignPublication == nil {
		return nil, dborderowner.ErrInvalid
	}
	for _, role := range [...]dborderproof.Role{
		dborderproof.AdmissionRole, dborderproof.PermitRole, dborderproof.OutcomeRole,
		dborderproof.CloseRole, dborderproof.ResourcesRole, dborderproof.PublicationRole,
	} {
		if _, ok := config.Proof.Keys[role]; !ok {
			return nil, dborderowner.ErrInvalid
		}
	}
	cnpg, bao := config.CNPG.Writer.Writer, config.OpenBao.Broker.Identity
	return dborderproof.NewVerifier(dborderproof.Settings{
		Scope: config.Registry.Scope, Audience: config.Proof.Audience, ControllerSubjectID: "service_account:" + config.ControllerID,
		CNPGWriter:    dborderproof.Principal{Name: cnpg.Username, UID: cnpg.UID},
		BindingWriter: dborderproof.Principal{Name: bao.Principal, UID: bao.UID},
		ClusterID:     config.Registry.ClusterID, NamespaceUID: config.Registry.NamespaceUID, Vault: config.Registry.Vault,
	}, config.Proof.Keys, config.Proof.Checks)
}

func openNativeOwner(ctx context.Context, config NativeOwnerConfig, registry *dborderowner.Store,
	verifiers dborderowner.EffectVerifiers, correlate dborderowner.VerifyEffectCorrelation, plan *NativePlan,
) (*NativeOwner, error) {
	fence, err := dborderowner.OpenEffectFence(ctx, registry, verifiers)
	if err != nil {
		return nil, err
	}
	effectsRegistry, err := dborderowner.NewEffectRegistry(fence, correlate)
	if err != nil {
		return nil, err
	}
	resolveTarget, err := plan.CreatePlanResolver(fence.FindFrozenPlan)
	if err != nil {
		return nil, err
	}
	cnpg, admission, err := openNativeCNPG(config.CNPG, fence, plan, resolveTarget)
	if err != nil {
		return nil, err
	}
	baoConfig := config.OpenBao
	baoConfig.Material.ReadOrder, err = plan.MaterialReader(NativePlanJournal{ReadOrder: registry.Find, ReadFrozenPlan: fence.FindFrozenPlan})
	if err != nil {
		return nil, err
	}
	bao, err := openNativeOpenBao(baoConfig, config.Registry, registry, fence, verifiers)
	if err != nil {
		return nil, err
	}
	effects, err := NewNativeEffectAuthority(NativeEffectConfig{
		Resources: cnpg, Binding: bao, Registry: effectsRegistry, SignPublication: config.SignPublication,
	})
	if err != nil {
		return nil, err
	}
	coordinatorConfig := config.coordinatorConfig()
	coordinatorConfig.Registry, coordinatorConfig.Effects = effectsRegistry, effects
	coordinator, err := NewAdmittedOrderCoordinator(coordinatorConfig)
	if err != nil {
		return nil, err
	}
	return &NativeOwner{Coordinator: coordinator, Admission: admission, registry: registry}, nil
}

func openNativeCNPG(cfg NativeCNPGAuthorities, fence *dborderowner.EffectFence, plan *NativePlan,
	resolveTarget dbordereffect.ResolveCreatePlan,
) (*dbordereffect.CNPGReconciler, http.Handler, error) {
	admission := cfg.Admission
	admission.VerifyNamespace, admission.ResolvePlan = cfg.Writer.VerifyNamespace, resolveTarget
	admission.Consume = func(ctx context.Context, claim dbordereffect.CreateClaim, signed dbordereffect.SignedCreatePermit) (dborderowner.EffectDispatch, error) {
		return fence.Consume(ctx, signed.Permit, claim.Request, signed.Proof)
	}
	handler, err := dbordereffect.New(admission)
	if err != nil {
		return nil, nil, err
	}
	writerCfg, observerCfg := cfg.Writer, cfg.Observer
	writerCfg.ConfirmGuard = cfg.Guard.Confirm
	writerCfg.Reserve, writerCfg.Retire = fence.ReserveCNPGCreate, fence.RetireCNPGCreate
	observerCfg.ReadDispatch = fence.Find
	writerCfg.ResolvePlan, observerCfg.ResolvePlan = resolveTarget, resolveTarget
	writer, err := dbordereffect.NewCNPGCreateClient(writerCfg)
	if err != nil {
		return nil, nil, err
	}
	observer, err := dbordereffect.NewCNPGCreateObserver(observerCfg)
	if err != nil {
		return nil, nil, err
	}
	reconciler, err := dbordereffect.NewCNPGReconciler(dbordereffect.CNPGReconcilerConfig{Writer: writer, Observer: observer, Journal: fence,
		ResolveObjects: plan.ResolveObjects, SignOutcome: cfg.SignOutcome, SignResources: cfg.SignResources})
	return reconciler, handler, err
}

func openNativeOpenBao(cfg NativeOpenBaoAuthorities, owner dborderowner.Config, registry *dborderowner.Store,
	fence *dborderowner.EffectFence, verifiers dborderowner.EffectVerifiers,
) (*dbordereffect.OpenBaoBindingReconciler, error) {
	brokerCfg, audit := cfg.Broker, cfg.NativeIssuer.Audit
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
	nativeIssuer, err := openNativeIssuer(cfg, registry, fence)
	if err != nil {
		return nil, err
	}
	brokerCfg.Fence, brokerCfg.ExpectedBinding, brokerCfg.CurrentPlan = fence, registry.ExpectedBinding, verifiers.CurrentPlan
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
	fence *dborderowner.EffectFence,
) (*dbordereffect.OpenBaoBindingIssuer, error) {
	readerCfg := cfg.Enrollment
	readerCfg.ExpectedBinding = registry.ExpectedBinding
	reader, err := dbordereffect.NewOpenBaoBindingEnrollmentReader(readerCfg)
	if err != nil {
		return nil, err
	}
	issueCfg := cfg.NativeIssuer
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
		return dbordereffect.OpenBaoBindingNativeEnrollment{Query: query, Role: readback.Lease.Role, Policy: readback.Lease.Policy, ValidUntil: until}, nil
	}
	native, err := dbordereffect.NewOpenBaoBindingNativeIssuer(issueCfg)
	if err != nil {
		return nil, err
	}
	return dbordereffect.NewOpenBaoBindingIssuer(dbordereffect.OpenBaoBindingIssuerConfig{Scope: issueCfg.Scope, Audit: issueCfg.Audit,
		VaultPathPrefix: issueCfg.VaultPathPrefix, Identity: cfg.Broker.Identity,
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
	reader, err := dbordereffect.NewOpenBaoCurrentBindingReader(current)
	if err != nil {
		return nil, err
	}
	observer.ExpectedBinding, observer.ResolvePlan = registry.ExpectedBinding, resolveFrozen
	observer.ReadDispatch, observer.ReadIssuance, observer.ReadCurrent = fence.Find, issuer.ReadIssuance, reader
	return dbordereffect.NewOpenBaoBindingObserver(observer)
}
