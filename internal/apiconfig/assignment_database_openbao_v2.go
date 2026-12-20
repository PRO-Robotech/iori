// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	assignmentOpenBaoAuditDevice       = "mvp"
	assignmentOpenBaoBrokerPrincipal   = "system:serviceaccount:prt-iori:iori-controller"
	assignmentOpenBaoValuesPrincipal   = "system:serviceaccount:prt-iori:iori-proxy"
	assignmentOpenBaoMetadataPrincipal = "system:serviceaccount:prt-iori:iori-openbao-binding-lease"
	assignmentOpenBaoHashPrincipal     = "system:serviceaccount:prt-openbao:openbao-platform-controller"
)

// AssignmentDatabaseOpenBaoV2Current supplies the three independent owners
// of the native current-binding read. Only single-request OpenBao credentials
// are passed to the reader. The owners retain their Kubernetes identities.
type AssignmentDatabaseOpenBaoV2Current struct {
	ValuesRole, MetadataRole, AuditHashRole dbordereffect.OpenBaoCurrentRole
	IssueValues                             dbordereffect.IssueOpenBaoCurrentCredential
	IssueMetadata                           dbordereffect.IssueOpenBaoCurrentCredential
	HashAudit                               func(context.Context, dbordereffect.OpenBaoCurrentHashInput) (dbordereffect.OpenBaoCurrentHashes, error)
}

// AssignmentDatabaseOpenBaoV2Config contains installation-level coordinates
// and protected ports. The accepted order authority is called during effects.
type AssignmentDatabaseOpenBaoV2Config struct {
	Vault                            vaultkv.Endpoint
	Observer                         kindidentity.DatabaseEnrollmentObserverLogin
	OfferTokenFile, AuditTokenFile   string
	AuditDeviceEpoch, AuditEpochHMAC string
	Timeout, TokenTTL                time.Duration
	AuditClockUncertainty            time.Duration
	FingerprintKeyID                 string
	FingerprintKeyFile               string
	IssuanceSeedFile                 string
	IssuancePublicKeyFile            string
	EnrollmentLeasePublicKeyFile     string
	Confirm                          kindidentity.BaoDatabaseEnrollmentConfirmationSource
	ConfirmFoundation                kindidentity.BaoDatabaseFoundationAuditSource
	ConfirmInitialBinding            kindidentity.DatabaseInitialBindingConfirmationSource
	ReadLease                        func(context.Context, DatabaseEnrollmentReportReadback, dbordereffect.OpenBaoBindingIssuanceQuery) (dbordereffect.OpenBaoBindingEnrollmentLease, []byte, error)
	OpenCurrent                      func(context.Context, DatabaseEnrollmentReportReadback) (AssignmentDatabaseOpenBaoV2Current, error)
}

type AssignmentDatabaseOpenBaoV2 struct {
	cfg AssignmentDatabaseOpenBaoV2Config
}

func NewAssignmentDatabaseOpenBaoV2(cfg AssignmentDatabaseOpenBaoV2Config) (*AssignmentDatabaseOpenBaoV2, error) {
	vault, login := cfg.Vault, cfg.Observer
	paths := []string{login.OpenBaoCAFile, login.KubernetesTokenFile, login.ReaderTokenFile, cfg.OfferTokenFile, cfg.AuditTokenFile,
		cfg.FingerprintKeyFile, cfg.IssuanceSeedFile, cfg.IssuancePublicKeyFile, cfg.EnrollmentLeasePublicKeyFile}
	if vault.Origin != databaseOpenBaoOrigin || vault.Namespace != "" || vault.AuthMode != vaultkv.AuthProtectedOAuth || vault.Validate() != nil ||
		login.OpenBaoOrigin != vault.Origin || !jwsv1.ValidJTI(login.PodUID) || !jwsv1.ValidJTI(cfg.AuditDeviceEpoch) ||
		!validAssignmentOpenBaoAuditHash(cfg.AuditEpochHMAC) || !jwsv1.ValidID(cfg.FingerprintKeyID) ||
		cfg.Timeout <= 0 || cfg.Timeout > 30*time.Second || cfg.TokenTTL <= 0 || cfg.TokenTTL > 30*time.Second ||
		cfg.TokenTTL%time.Second != 0 || cfg.AuditClockUncertainty < 0 || cfg.AuditClockUncertainty >= 15*time.Second ||
		cfg.Confirm == nil || cfg.ConfirmFoundation == nil || cfg.ConfirmInitialBinding == nil || cfg.ReadLease == nil || cfg.OpenCurrent == nil ||
		!distinctAssignmentDatabaseFiles(nil, paths...) {
		return nil, dborderowner.ErrInvalid
	}
	return &AssignmentDatabaseOpenBaoV2{cfg: cfg}, nil
}

// Bind leaves the caller's CNPG configuration and independently enrolled
// signers and audit projection in place when adding this provider.
func (c *AssignmentDatabaseOpenBaoV2) Bind(ctx context.Context, enrollment AssignmentDatabaseOrderRuntimeEnrollment,
	runtime *NativeDatabaseOrderRuntime,
) error {
	if c == nil || ctx == nil || runtime == nil || enrollment.OpenBao == nil {
		return dborderowner.ErrInvalid
	}
	binding, report := enrollment.Binding, *enrollment.OpenBao
	receipt := report.Receipt
	if ctx.Err() != nil || !time.Now().Before(binding.ExpiresAt) || !time.Now().Before(report.Assignment.ValidUntil) {
		return dborderowner.ErrUnavailable
	}
	if receipt.Version != kindidentity.DatabaseEnrollmentKubernetesVersion || receipt.Scope != binding.Scope ||
		enrollment.Enrollment.Scope != binding.Scope || receipt.BindingMount != c.cfg.Vault.KVMount ||
		!matchesV2Assignment(enrollment, report.Assignment, receipt.Generation) {
		return dborderowner.ErrDenied
	}
	openBao := runtime.Owner.OpenBao
	registry := runtime.Owner.Registry
	probeConfig := dborderbridge.NativeDatabaseProviderProbeConfig{}
	if runtime.ProviderProbe != nil {
		probeConfig = *runtime.ProviderProbe
	}
	if openBao.NativeIssuer.CreateCredential != nil || openBao.NativeIssuer.LookupCredential != nil || openBao.NativeIssuer.AuditCredential != nil ||
		openBao.NativeIssuer.VerifyEnrollment != nil || openBao.ConfirmAuditEnrollment != nil || openBao.Current.IssueValues != nil ||
		openBao.Current.IssueMetadata != nil || openBao.Current.HashAudit != nil || openBao.Current.AttestSource != nil ||
		openBao.Enrollment.ReadCredential != nil || openBao.Enrollment.ReadLease != nil || len(openBao.IssuanceSigningKey) != 0 ||
		len(openBao.IssuanceVerificationKey) != 0 || probeConfig.OpenBao.Credential != nil || probeConfig.OpenBao.ConfirmEnrollment != nil ||
		probeConfig.OpenBao.DatabaseEnrollment != nil {
		return dborderowner.ErrInvalid
	}
	vault := c.cfg.Vault
	vault.Namespace = receipt.Namespace
	prefix := receipt.BindingMount + "/data/orders"
	writer := runtime.Owner.CNPG.Writer.Writer
	broker := dbordereffect.OpenBaoBrokerIdentity{Principal: writer.Username, UID: writer.UID}
	if broker.Principal != assignmentOpenBaoBrokerPrincipal || !jwsv1.ValidJTI(broker.UID) ||
		!pinAssignmentDatabaseScope(binding.Scope, &registry.Scope) || !pinAssignmentDatabaseVault(vault, &registry.Vault) ||
		!pinAssignmentDatabaseValue(prefix, &registry.VaultPathPrefix) {
		return dborderowner.ErrDenied
	}
	login := c.cfg.Observer
	if !pinAssignmentDatabaseValue(report.OpenBaoServerSPKISHA256, &login.ServerSPKISHA256) {
		return dborderowner.ErrDenied
	}
	source := dbordereffect.OpenBaoAuditSource{Vault: vault, DeviceID: assignmentOpenBaoAuditDevice, DeviceEpoch: c.cfg.AuditDeviceEpoch,
		NamespaceID: receipt.NamespaceID, MountAccessor: receipt.BindingAccessor}
	query := dbordereffect.OpenBaoProviderEnrollmentQuery{Scope: binding.Scope, Class: spec.DatabaseClassPostgresSmall,
		Audit: source, VaultPathPrefix: prefix, Generation: receipt.Generation, ServerSPKI: login.ServerSPKISHA256}
	confirm := func(ctx context.Context, scope dborderowner.Scope, generation string) (kindidentity.DatabaseEnrollmentConfirmation, error) {
		var none kindidentity.DatabaseEnrollmentConfirmation
		if scope != query.Scope || generation != query.Generation {
			return none, dborderowner.ErrDenied
		}
		fact, err := c.cfg.Confirm(ctx, scope, generation)
		if err != nil || !matchesV2Assignment(enrollment, fact, generation) || fact.AssignmentID != report.Assignment.AssignmentID {
			return none, dborderowner.ErrUnavailable
		}
		return fact, nil
	}
	credentials, err := kindidentity.NewBaoDatabaseV2ProviderCredentials(kindidentity.BaoDatabaseV2ProviderCredentialsConfig{
		Enrollment: receipt, Query: query, Observer: login, OfferTokenFile: c.cfg.OfferTokenFile, AuditTokenFile: c.cfg.AuditTokenFile,
		Confirm: confirm, ConfirmFoundation: c.cfg.ConfirmFoundation,
	})
	if err != nil {
		return err
	}
	current, err := c.cfg.OpenCurrent(ctx, report)
	if err != nil || !current.valid(broker) {
		return dborderowner.ErrUnavailable
	}
	material, err := c.loadMaterial(openBao)
	if err != nil {
		return err
	}
	defer clear(material.seed)
	defer clear(material.fingerprint[:])

	roots, err := LoadRoots(login.OpenBaoCAFile)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	openBao.Broker = dbordereffect.OpenBaoBrokerConfig{Scope: binding.Scope, Vault: vault, VaultPathPrefix: prefix, RootCAs: roots,
		ServerSPKISHA256: query.ServerSPKI, Timeout: c.cfg.Timeout, Identity: broker, FingerprintKeyID: c.cfg.FingerprintKeyID,
		FingerprintKey: material.fingerprint, AuditClock: dbordereffect.OpenBaoAuditClockPolicy{
			Source: source, AuditClockUncertainty: c.cfg.AuditClockUncertainty},
		SignPermit: openBao.Broker.SignPermit}
	initial := assignmentOpenBaoV2InitialBinding{config: c.cfg, report: report, query: query, login: login}
	openBao.NativeIssuer = dbordereffect.OpenBaoBindingNativeIssuerConfig{Scope: binding.Scope, Audit: source, VaultPathPrefix: prefix,
		EnvironmentScoped: true, ScalarTokenCreate: true, Generation: query.Generation, AuditDevicePath: assignmentOpenBaoAuditDevice,
		AuditEpochHMAC: c.cfg.AuditEpochHMAC, RootCAs: roots, ServerSPKISHA256: query.ServerSPKI, Timeout: c.cfg.Timeout, TokenTTL: c.cfg.TokenTTL,
		ClockUncertainty: c.cfg.AuditClockUncertainty, CreateCredential: initial.create, LookupCredential: initial.lookup,
		AuditCredential: credentials.AuditCredential}
	openBao.Enrollment = dbordereffect.OpenBaoBindingEnrollmentReaderConfig{Scope: binding.Scope, Audit: source, VaultPathPrefix: prefix,
		EnvironmentScoped: true, Generation: query.Generation, RootCAs: roots, ServerSPKISHA256: query.ServerSPKI,
		LeasePublicKey: material.lease, Timeout: c.cfg.Timeout, ReadLease: initial.readLease, ReadCredential: initial.readCredential}
	openBao.InitialWriteTimeout = 15 * time.Second
	probeConfig.OpenBao = dbordereffect.OpenBaoProviderProbeAuthorities{Credential: credentials.Credential, ConfirmEnrollment: credentials.ConfirmEnrollment}
	probe, err := dbordereffect.NewOpenBaoProviderProbe(openBao.Broker, openBao.NativeIssuer, openBao.Enrollment, probeConfig.OpenBao)
	if err != nil {
		return err
	}
	openBao.ConfirmAuditEnrollment = initial.confirmAudit(probe)
	openBao.Current = dbordereffect.OpenBaoCurrentConfig{Scope: binding.Scope, Audit: source, VaultPathPrefix: prefix, EnvironmentScoped: true,
		RootCAs: roots, Timeout: c.cfg.Timeout, Broker: broker, FingerprintKeyID: c.cfg.FingerprintKeyID, FingerprintKey: material.fingerprint,
		ValuesRole: current.ValuesRole, MetadataRole: current.MetadataRole, AuditHashRole: current.AuditHashRole,
		AttestSource: probe.AttestSource, IssueValues: current.IssueValues, IssueMetadata: current.IssueMetadata, HashAudit: current.HashAudit}
	observer := &openBao.Observer
	observer.Scope, observer.Audit, observer.VaultPathPrefix = binding.Scope, source, prefix
	observer.EnvironmentScoped, observer.Identity, observer.FingerprintKeyID = true, broker, c.cfg.FingerprintKeyID
	observer.Timeout, observer.AuditClockUncertainty = c.cfg.Timeout, c.cfg.AuditClockUncertainty
	if ctx.Err() != nil || !time.Now().Before(binding.ExpiresAt) {
		return dborderowner.ErrUnavailable
	}
	openBao.IssuanceSigningKey = ed25519.NewKeyFromSeed(material.seed)
	openBao.IssuanceVerificationKey = material.issuance
	registry.EnvironmentScoped = true
	runtime.Owner.Registry, runtime.Owner.OpenBao, runtime.ProviderProbe = registry, openBao, &probeConfig
	return nil
}

type assignmentOpenBaoV2Materials struct {
	seed        []byte
	issuance    ed25519.PublicKey
	lease       ed25519.PublicKey
	fingerprint [sha256.Size]byte
}

func (c *AssignmentDatabaseOpenBaoV2) loadMaterial(owner dborderbridge.NativeOpenBaoAuthorities) (assignmentOpenBaoV2Materials, error) {
	var none assignmentOpenBaoV2Materials
	lease, err := loadD5LeasePublicKey(c.cfg.EnrollmentLeasePublicKeyFile)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	seed, issuance, err := loadD5LeaseSigningKey(c.cfg.IssuanceSeedFile, c.cfg.IssuancePublicKeyFile)
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	if lease.Equal(issuance) || len(owner.Enrollment.LeasePublicKey) != 0 && !owner.Enrollment.LeasePublicKey.Equal(lease) {
		clear(seed)
		return none, dborderowner.ErrDenied
	}
	raw, err := readMaterial(c.cfg.FingerprintKeyFile, sha256.Size, true)
	defer clear(raw)
	var fingerprint [sha256.Size]byte
	if err != nil || len(raw) != sha256.Size || copy(fingerprint[:], raw) != sha256.Size || fingerprint == ([sha256.Size]byte{}) {
		clear(seed)
		return none, dborderowner.ErrUnavailable
	}
	return assignmentOpenBaoV2Materials{seed: seed, issuance: issuance, lease: lease, fingerprint: fingerprint}, nil
}

func matchesV2Assignment(enrollment AssignmentDatabaseOrderRuntimeEnrollment, fact kindidentity.DatabaseEnrollmentConfirmation,
	generation string,
) bool {
	binding := enrollment.Binding
	return fact.Scope == binding.Scope && fact.EnrollmentGeneration == generation && fact.AssignmentGeneration == binding.Generation &&
		fact.AssignmentRevision == binding.Revision && fact.WorkloadServiceAccountID == binding.ServiceAccountID &&
		fact.WorkloadClientID == binding.ClientID && fact.WALGeneration == enrollment.Approval.Generation
}

func (c AssignmentDatabaseOpenBaoV2Current) valid(broker dbordereffect.OpenBaoBrokerIdentity) bool {
	if c.IssueValues == nil || c.IssueMetadata == nil || c.HashAudit == nil ||
		c.ValuesRole.Principal != assignmentOpenBaoValuesPrincipal || c.MetadataRole.Principal != assignmentOpenBaoMetadataPrincipal ||
		c.AuditHashRole.Principal != assignmentOpenBaoHashPrincipal {
		return false
	}
	seen := map[string]bool{broker.UID: true}
	for _, role := range [...]dbordereffect.OpenBaoCurrentRole{c.ValuesRole, c.MetadataRole, c.AuditHashRole} {
		if !jwsv1.ValidJTI(role.UID) || seen[role.UID] {
			return false
		}
		seen[role.UID] = true
	}
	return true
}

func validAssignmentOpenBaoAuditHash(value string) bool {
	digest, ok := strings.CutPrefix(value, "hmac-sha256:")
	if !ok || len(digest) != sha256.Size*2 {
		return false
	}
	for _, c := range digest {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

type assignmentOpenBaoV2InitialBinding struct {
	config AssignmentDatabaseOpenBaoV2Config
	report DatabaseEnrollmentReportReadback
	query  dbordereffect.OpenBaoProviderEnrollmentQuery
	login  kindidentity.DatabaseEnrollmentObserverLogin
}

func (c assignmentOpenBaoV2InitialBinding) pin() databaseidentity.OpenBaoEnrollment {
	return databaseidentity.OpenBaoEnrollment{Generation: c.query.Generation, NamespaceID: c.query.Audit.NamespaceID, MountAccessor: c.query.Audit.MountAccessor}
}
