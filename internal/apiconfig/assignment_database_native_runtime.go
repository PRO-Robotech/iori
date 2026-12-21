// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// The installation enrolls the authorities. A declaration can select neither a
// provider endpoint nor a SQL login, an issuer or a Kubernetes credential.
type assignmentDatabaseNativeRuntime struct {
	CNPGFile              string                              `json:"cnpgFile"`
	Audience              string                              `json:"audience"`
	MaxPermit             Duration                            `json:"maxPermit"`
	PollInterval          Duration                            `json:"pollInterval"`
	DiscoveryTimeout      Duration                            `json:"discoveryTimeout"`
	ReconcileTimeout      Duration                            `json:"reconcileTimeout"`
	Admission             assignmentDatabaseAdmission         `json:"admission"`
	CapturePublicKeyFile  string                              `json:"capturePublicKeyFile"`
	PublishedBindingProof bool                                `json:"publishedBindingProof,omitempty"`
	Close                 assignmentDatabaseCloseVerification `json:"close"`
	Signing               assignmentDatabaseEffectSigning     `json:"signing"`
	OpenBao               assignmentDatabaseNativeOpenBao     `json:"openBao"`
}

type assignmentDatabaseNativeOpenBao struct {
	Ports                        AssignmentDatabaseOpenBaoV2PortsConfig `json:"ports"`
	AuditDeviceEpoch             string                                 `json:"auditDeviceEpoch"`
	AuditEpochHMAC               string                                 `json:"auditEpochHmac"`
	AuditClockUncertainty        Duration                               `json:"auditClockUncertainty"`
	TokenTTL                     Duration                               `json:"tokenTTL"`
	FingerprintKeyID             string                                 `json:"fingerprintKeyId"`
	FingerprintKeyFile           string                                 `json:"fingerprintKeyFile"`
	IssuanceSeedFile             string                                 `json:"issuanceSeedFile"`
	IssuancePublicKeyFile        string                                 `json:"issuancePublicKeyFile"`
	EnrollmentLeasePublicKeyFile string                                 `json:"enrollmentLeasePublicKeyFile"`
}

type loadedAssignmentDatabaseNative struct {
	profile   assignmentDatabaseNativeRuntime
	cnpg      *AssignmentDatabaseCNPG
	admission *loadedAssignmentDatabaseAdmission
	ports     *AssignmentDatabaseOpenBaoV2Ports
	material  *assignmentCNPGMaterialClient
	reserved  []string
}

func (cfg assignmentControllerConfig) validateDatabaseRuntime(external bool) error {
	p := cfg.DatabaseOrderRuntime
	if p == nil {
		if !external && (cfg.DatabaseOrderAudit != nil || cfg.DatabaseOpenBaoAudit != nil) {
			return errors.New("database order audit requires the installed native database order factory")
		}
		return nil
	}
	if external {
		return errors.New("database order runtime cannot combine installed and external factories")
	}
	dir := cfg.DatabaseOrderDirectory
	if dir == nil || dir.EnrollmentReport == nil || dir.EnrollmentReport.EnrollmentVersion != kindidentity.DatabaseEnrollmentKubernetesVersion ||
		dir.PublicationPeer == nil || !dir.PublicationPeer.UseActiveAssignment || dir.StatusPeer == nil ||
		cfg.DatabaseOrderAudit == nil || cfg.DatabaseOrderAudit.ItemReader == nil || cfg.DatabaseOpenBaoAudit == nil {
		return errors.New("database order runtime requires Kubernetes enrollment, active publication and status peers, and both native audit readers")
	}
	if !jwsv1.ValidID(p.Audience) || p.MaxPermit.Value() <= 0 || p.MaxPermit.Value() > dborderproof.MaxValidity ||
		p.PollInterval.Value() <= 0 || p.PollInterval.Value() >= assignmentDatabaseOwnerLease ||
		p.DiscoveryTimeout.Value() <= 0 || p.DiscoveryTimeout.Value() > assignmentDatabaseOwnerLease ||
		p.ReconcileTimeout.Value() <= 0 || p.ReconcileTimeout.Value() > assignmentDatabaseOwnerLease ||
		!validMaterialPath(p.CNPGFile) || !validMaterialPath(p.CapturePublicKeyFile) || !p.Close.SQL.valid() {
		return errors.New("invalid database order runtime authority or session limits")
	}
	if cfg.DatabaseOrderAudit.KindConfigurationSHA256 != "" && p.ReconcileTimeout.Value() <= dbordereffect.CNPGKindQualificationAuditFloor {
		return errors.New("Kind database order reconcile timeout must exceed the qualification audit windows")
	}
	return nil
}

func (cfg assignmentControllerConfig) openDatabaseRuntime(claims *controllerEndpointClaims) (*loadedAssignmentDatabaseNative, error) {
	return cfg.openDatabaseRuntimeWithTransport(claims, AssignmentDatabaseQualificationEndpoint.load)
}

// Keep the enrolled paths intact while opening the qualification transport.
// The Kind guard independently binds those same paths to the reader.
func (cfg assignmentControllerConfig) openDatabaseRuntimeWithTransport(claims *controllerEndpointClaims,
	load func(AssignmentDatabaseQualificationEndpoint, time.Duration) (ownerhttp.Config, error),
) (*loadedAssignmentDatabaseNative, error) {
	profile := cfg.DatabaseOrderRuntime
	if profile == nil {
		return nil, nil
	}
	if err := cfg.validateDatabaseRuntime(false); err != nil {
		return nil, err
	}
	p := *profile
	bao := p.OpenBao
	dir := cfg.DatabaseOrderDirectory
	kube := databaseControllerMount
	if bao.Ports.OpenBaoCAFile != kube+"openbao-root.crt" || !jwsv1.ValidJTI(bao.AuditDeviceEpoch) ||
		!validAssignmentOpenBaoAuditHash(bao.AuditEpochHMAC) || !jwsv1.ValidID(bao.FingerprintKeyID) ||
		bao.TokenTTL.Value() <= 0 || bao.TokenTTL.Value() > 30*time.Second || bao.TokenTTL.Value()%time.Second != 0 ||
		bao.AuditClockUncertainty.Value() < 0 || bao.AuditClockUncertainty.Value() >= 15*time.Second {
		return nil, dborderowner.ErrInvalid
	}
	files := []string{p.CNPGFile, dir.GuardConfigFile, dir.Listen.CertificateFile, dir.Listen.KeyFile,
		cfg.DatabaseOrderAudit.ItemReader.TokenFile, bao.Ports.GrantPublicKeyFile, bao.FingerprintKeyFile, bao.IssuanceSeedFile,
		bao.IssuancePublicKeyFile, bao.EnrollmentLeasePublicKeyFile, kube + "token", kube + "database-offer-token",
		kube + "database-enrollment-token", kube + "database-audit-token"}
	if cfg.DatabaseOrderAudit.AuditFile != "" || cfg.DatabaseOrderAudit.KindConfigurationSHA256 == "" {
		files = append(files, cfg.DatabaseOrderAudit.AuditFile)
	}
	if !distinctAssignmentDatabaseFiles(nil, files...) {
		return nil, dborderowner.ErrInvalid
	}
	cnpg, err := LoadAssignmentDatabaseCNPG(p.CNPGFile)
	if err != nil {
		return nil, fmt.Errorf("load controller CNPG profile: %w", err)
	}
	if cfg.StateVolume != "" && cnpg.file.ApprovedDirectory == cfg.StateDirectory {
		if cfg.journal == nil {
			return nil, errors.New("installed database order runtime requires the open controller journal")
		}
		cnpg.openJournal = cfg.journal.OpenPrivateDirectory
	}
	_, api, err := dir.pins()
	if err != nil {
		return nil, fmt.Errorf("load database directory pins: %v: %w", err, dborderowner.ErrDenied)
	}
	if cnpg.serverPin != api || cnpg.file.WebhookName != dir.CNPGWebhookName {
		return nil, fmt.Errorf("database directory does not match CNPG server or webhook: %w", dborderowner.ErrDenied)
	}
	if cnpg.file.Kubernetes.ServerCA == nil {
		return nil, errors.New("installed database order runtime requires the account server CA and material reader")
	}
	audit := cfg.DatabaseOrderAudit
	endpoint := AssignmentDatabaseQualificationEndpoint{Owner: audit.Owner, PeerSPKISHA256: audit.KindPeerSPKISHA256}
	transport, err := load(endpoint, p.ReconcileTimeout.Value())
	if err != nil {
		return nil, fmt.Errorf("open qualification capture transport: %w", err)
	}
	var evidence cnpgKindControllerEvidenceReaders
	if audit.KindConfigurationSHA256 != "" {
		evidence, err = cnpg.bindKindControllerEvidence(dir.GuardConfigFile, p.CapturePublicKeyFile, audit.Owner.TLS)
	} else {
		err = cnpg.bindRemoteCertificateMetadata(transport)
	}
	if err != nil {
		return nil, fmt.Errorf("bind controller CNPG evidence: %w", err)
	}
	auditKey, err := decodeProofKey(audit.CutPublicKey)
	if err != nil {
		return nil, fmt.Errorf("load CNPG audit cut key: %w", err)
	}
	material, err := newAssignmentCNPGMaterialClient(transport, auditKey)
	if err != nil {
		return nil, fmt.Errorf("open CNPG material reader: %w", err)
	}
	material.readKindEvidence = evidence.material
	if p.PublishedBindingProof {
		if evidence.published == nil || cnpg.file.Migration == nil {
			return nil, fmt.Errorf("published binding needs a migration profile and evidence: %w", dborderowner.ErrDenied)
		}
		material.confirmPublished = evidence.published
	}
	if !distinctAssignmentDatabaseFiles(files, cnpg.file.ApprovalPublicKeyFile, p.CapturePublicKeyFile) || p.Admission.ServingPinFile == "" {
		return nil, dborderowner.ErrInvalid
	}
	files = append(files, cnpg.file.ApprovalPublicKeyFile, p.CapturePublicKeyFile)
	admission, err := p.Admission.open(cfg.Timeout.Value(), claims, files...)
	if err != nil {
		return nil, fmt.Errorf("open database admission: %w", err)
	}
	files = append(files, p.Admission.Proof.PublicKeyFile, p.Admission.servingMaterial(),
		p.Admission.Owner.TLS.CertificateFile, p.Admission.Owner.TLS.KeyFile)
	if !distinctAssignmentDatabaseFiles(files, p.Close.Proof.PublicKeyFile, p.Close.SQL.Directory.DSNFile, p.Close.SQL.Connection.DSNFile) {
		return nil, dborderowner.ErrInvalid
	}
	ports, err := NewAssignmentDatabaseOpenBaoV2Ports(bao.Ports)
	if err != nil {
		return nil, fmt.Errorf("open database OpenBao ports: %w", err)
	}
	return &loadedAssignmentDatabaseNative{profile: p, cnpg: cnpg, admission: admission, ports: ports, material: material, reserved: files}, nil
}

// The directory is initialized after the workload factory. Resolve its live
// sources on each confirmed assignment, never while loading static config.
func (n *loadedAssignmentDatabaseNative) factory(w *loadedAssignmentInstallationWorkload, cfg assignmentControllerConfig,
	registry dborderbridge.InstallationRegistry,
) AssignmentDatabaseOrderRuntimeFactory {
	return func(ctx context.Context, input AssignmentDatabaseOrderRuntimeEnrollment) (NativeDatabaseOrderRuntime, time.Time, error) {
		var none NativeDatabaseOrderRuntime
		if ctx == nil || ctx.Err() != nil || w == nil || w.embedded == nil || w.embedded.wal == nil || w.embedded.local == nil ||
			w.embedded.local.preparation == nil || w.databaseEnrollments == nil || w.databaseEnrollments.reports == nil ||
			w.databaseWriterSessions == nil || w.databaseWriterSessions.bindingControl == nil || w.databaseWriterSessions.enrollments != w.databaseEnrollments ||
			input.OpenBao == nil || cfg.Iori.FederatedCredential == nil {
			return none, time.Time{}, dborderowner.ErrUnavailable
		}
		if err := validateAssignmentDatabaseEnrollment(input.ConfirmedScopeEnrollment, input.Binding.Scope, registry); err != nil {
			return none, time.Time{}, err
		}
		binding := input.Binding
		vault, err := w.embedded.local.preparation.assignmentDatabasePrimaryVault()
		if err != nil {
			return none, time.Time{}, err
		}
		projection, err := databaseOfferProjection(w.tokenScope, cfg.Iori.FederatedCredential.Kubernetes, vault.Origin)
		if err != nil {
			return none, time.Time{}, err
		}
		initial, err := w.databaseWriterSessions.initialBindingSource(*input.OpenBao)
		if err != nil {
			return none, time.Time{}, err
		}
		b := n.profile.OpenBao
		ports := *n.ports
		ports.sessions, ports.audit = w.databaseWriterSessions, w.databaseOpenBaoAudit
		provider, err := NewAssignmentDatabaseOpenBaoV2(AssignmentDatabaseOpenBaoV2Config{
			Vault: vault, Observer: kindidentity.DatabaseEnrollmentObserverLogin{
				OpenBaoOrigin: projection.OpenBaoOrigin, OpenBaoCAFile: projection.OpenBaoCAFile,
				KubernetesTokenFile: projection.KubernetesTokenFile, ReaderTokenFile: databaseControllerMount + "database-enrollment-token",
				PodName: projection.PodName, PodUID: projection.PodUID,
			},
			OfferTokenFile: projection.OfferTokenFile, AuditTokenFile: databaseControllerMount + "database-audit-token",
			AuditDeviceEpoch: b.AuditDeviceEpoch, AuditEpochHMAC: b.AuditEpochHMAC, Timeout: cfg.Timeout.Value(),
			TokenTTL: b.TokenTTL.Value(), AuditClockUncertainty: b.AuditClockUncertainty.Value(),
			FingerprintKeyID: b.FingerprintKeyID, FingerprintKeyFile: b.FingerprintKeyFile,
			IssuanceSeedFile: b.IssuanceSeedFile, IssuancePublicKeyFile: b.IssuancePublicKeyFile, EnrollmentLeasePublicKeyFile: b.EnrollmentLeasePublicKeyFile,
			Confirm: w.databaseEnrollments.confirmCurrent, ConfirmFoundation: w.databaseEnrollments.reports.ConfirmFoundationAudit,
			ConfirmInitialBinding: initial, ReadLease: ports.ReadLease, OpenCurrent: ports.OpenCurrent,
		})
		if err != nil {
			return none, time.Time{}, err
		}
		runtime := NativeDatabaseOrderRuntime{
			PollInterval: n.profile.PollInterval.Value(), DiscoveryTimeout: n.profile.DiscoveryTimeout.Value(), ReconcileTimeout: n.profile.ReconcileTimeout.Value(),
			Owner: dborderbridge.NativeOwnerConfig{ControllerID: binding.ControllerID, ControllerHomeAccountID: binding.HomeAccountID,
				Proof: dborderbridge.NativeProofAuthorities{Audience: n.profile.Audience}, MaxPermit: n.profile.MaxPermit.Value(),
				Registry: dborderowner.Config{Scope: binding.Scope, ClusterID: binding.ClusterID, EnvironmentScoped: true}},
		}
		if err := n.cnpg.Bind(ctx, input, &runtime); err != nil {
			return none, time.Time{}, err
		}
		owner := &runtime.Owner
		owner.Registry.NamespaceUID = owner.CNPG.Writer.Namespace.NamespaceUID
		if err := provider.Bind(ctx, input, &runtime); err != nil {
			return none, time.Time{}, err
		}
		ok := false
		defer func() {
			if !ok {
				clearDatabaseSessionMaterial(owner)
			}
		}()
		if err := n.admission.bind(owner, registry, binding); err != nil {
			return none, time.Time{}, err
		}
		wal := assignmentDatabaseSessionWAL{live: w.embedded.wal, enrolled: input.Approval}
		// Admission and qualification use the same enrolled controller and
		// metadata server. Keep the read-only SQL and WAL authority identical
		// to the ones used at close, and keep the two signing keys separate.
		qualify := AssignmentDatabaseQualificationReadProfile{Timeout: n.profile.ReconcileTimeout, SQL: n.profile.Close.SQL, CapturePublicKeyFile: n.profile.CapturePublicKeyFile}
		read, err := qualify.load(n.cnpg, registry, wal)
		if err != nil {
			return none, time.Time{}, err
		}
		if read.CapturePublicKey.Equal(n.admission.pin.PublicKey) || read.CapturePublicKey.Equal(n.cnpg.approvalKey) {
			return none, time.Time{}, dborderowner.ErrDenied
		}
		peer := n.admission.peer
		peer.Timeout = read.Timeout
		issuer, err := NewAssignmentDatabaseQualificationClient(registry.InstallationID, n.cnpg.approvalKey, peer)
		if err != nil {
			return none, time.Time{}, err
		}
		installer, err := NewAssignmentDatabaseQualificationInstaller(read, issuer)
		if err != nil {
			return none, time.Time{}, err
		}
		owner.CNPG.PrepareQualification = installer.Ensure
		if err := n.profile.Close.bind(owner, registry, binding, wal, n.reserved...); err != nil {
			return none, time.Time{}, err
		}
		reserved := append([]string{n.profile.Close.Proof.PublicKeyFile, n.profile.Close.SQL.Directory.DSNFile, n.profile.Close.SQL.Connection.DSNFile}, n.reserved...)
		if err := n.profile.Signing.bind(owner, reserved...); err != nil {
			return none, time.Time{}, err
		}
		if ctx.Err() != nil || !time.Now().Before(binding.ExpiresAt) {
			return none, time.Time{}, dborderowner.ErrUnavailable
		}
		ok = true
		return runtime, binding.ExpiresAt, nil
	}
}

// Called only for material owned by the installed session and after drain.
func clearDatabaseSessionMaterial(owner *dborderbridge.NativeOwnerConfig) {
	clear(owner.OpenBao.IssuanceSigningKey)
	clear(owner.OpenBao.Current.FingerprintKey[:])
	clear(owner.OpenBao.Broker.FingerprintKey[:])
	if keys := owner.EffectSigning; keys != nil {
		clear(keys.Permit.PrivateKey)
		clear(keys.Outcome.PrivateKey)
		clear(keys.Resources.PrivateKey)
		clear(keys.Publication.PrivateKey)
	}
}
