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
	"os"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	assignmentCNPGNativeMode    = "" // Existing source profiles omit the mode.
	assignmentCNPGPublishedMode = "published"
)

type assignmentDatabaseCNPGFile struct {
	Version                 int                                      `json:"version"`
	Mode                    string                                   `json:"mode,omitempty"`
	TenantMetrics           bool                                     `json:"tenantMetrics,omitempty"`
	Kubernetes              qualificationKube                        `json:"kubernetes"`
	WebhookName             string                                   `json:"webhookName"`
	ApprovedDirectory       string                                   `json:"approvedDirectory"`
	ApprovalPublicKeyFile   string                                   `json:"approvalPublicKeyFile"`
	QualificationActivation *assignmentCNPGQualificationActivation   `json:"qualificationActivation,omitempty"`
	Migration               *dborderbridge.CNPGMigrationInstallation `json:"migration,omitempty"`
}

// AssignmentDatabaseCNPG holds the installed native provider pins shared by
// every Environment assigned to this controller.
type AssignmentDatabaseCNPG struct {
	file              assignmentDatabaseCNPGFile
	serverPin         [sha256.Size]byte
	approvalKey       ed25519.PublicKey
	openJournal       func(string) (*os.File, error)
	serverCertificate dborderbridge.ReadCNPGServerCertificate
	migrationMetadata readCNPGMigrationMetadata
}

// LoadAssignmentDatabaseCNPG reads operator-installed CNPG settings and the
// independent public approval key from protected files. The qualification
// reader uses a dedicated projected credential when Bind observes a scope.
func LoadAssignmentDatabaseCNPG(path string) (*AssignmentDatabaseCNPG, error) {
	return loadAssignmentDatabaseCNPG(path, assignmentCNPGNativeMode)
}

func loadPublishedAssignmentDatabaseCNPG(path string) (*AssignmentDatabaseCNPG, error) {
	return loadAssignmentDatabaseCNPG(path, assignmentCNPGPublishedMode)
}

func loadAssignmentDatabaseCNPG(path, mode string) (*AssignmentDatabaseCNPG, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, fmt.Errorf("could not read trusted assignment CNPG configuration: %w", dborderowner.ErrUnavailable)
	}
	defer clear(raw)
	var file assignmentDatabaseCNPGFile
	if err := decodeStrictJSON(raw, &file, "assignment CNPG configuration"); err != nil {
		return nil, err
	}
	kube := file.Kubernetes
	serverPin, pinErr := ownerFingerprint(kube.ServerSPKISHA256)
	origin, originErr := ioriclient.NormalizeOrigin(kube.Origin)
	reserved := []string{path, databaseControllerMount + "token", databaseControllerMount + "effect-token",
		databaseControllerMount + "deployment-token", databaseControllerMount + "identity-token"}
	if file.Version != 1 || file.Mode != mode || pinErr != nil || serverPin == ([sha256.Size]byte{}) || originErr != nil || origin != kube.Origin ||
		kube.Timeout.Value() <= 0 || kube.Timeout.Value() > 30*time.Second ||
		(kube.Namespace != "" && kube.Namespace != databaseInfrastructureNamespace) || !jwsv1.ValidJTI(kube.NamespaceUID) ||
		!strings.Contains(file.WebhookName, ".") || strings.TrimSpace(file.WebhookName) != file.WebhookName ||
		!distinctAssignmentDatabaseFiles(reserved, file.ApprovedDirectory, file.ApprovalPublicKeyFile) {
		return nil, fmt.Errorf("invalid assignment CNPG configuration: %w", dborderowner.ErrInvalid)
	}
	if mode == assignmentCNPGPublishedMode {
		// Reject even empty credential fields in the installed publication profile.
		var credentials struct {
			Kubernetes struct {
				CAFile    json.RawMessage `json:"caFile"`
				TokenFile json.RawMessage `json:"readTokenFile"`
			} `json:"kubernetes"`
		}
		if !file.validPublishedProfile() || json.Unmarshal(raw, &credentials) != nil ||
			credentials.Kubernetes.CAFile != nil || credentials.Kubernetes.TokenFile != nil {
			return nil, dborderowner.ErrInvalid
		}
	} else if !distinctAssignmentDatabaseFiles(append(reserved, file.ApprovedDirectory, file.ApprovalPublicKeyFile), kube.CAFile, kube.TokenFile) {
		return nil, dborderowner.ErrInvalid
	}
	if activation := file.QualificationActivation; activation != nil && (!kube.ManagedQualification ||
		!distinctAssignmentDatabaseFiles(append(reserved, file.ApprovedDirectory, file.ApprovalPublicKeyFile, kube.CAFile), activation.CAFile, activation.CertificateFile) ||
		!validMaterialPath(activation.WriterTokenFile) || activation.WriterTokenFile == activation.CAFile || activation.WriterTokenFile == activation.CertificateFile) {
		return nil, dborderowner.ErrInvalid
	}
	if file.TenantMetrics && (!kube.ManagedQualification || kube.ServerCA == nil ||
		kube.ServerCA.IssuerName != tenantCertificateIssuer ||
		kube.ServerCA.CASecretWriter.Username != "system:serviceaccount:prt-openbao:openbao-platform-controller") {
		return nil, dborderowner.ErrDenied
	}
	key, err := loadD5LeasePublicKey(file.ApprovalPublicKeyFile)
	if err != nil {
		return nil, fmt.Errorf("could not read trusted CNPG plan approval key: %w", dborderowner.ErrUnavailable)
	}
	return &AssignmentDatabaseCNPG{file: file, serverPin: serverPin, approvalKey: key}, nil
}

func (f assignmentDatabaseCNPGFile) validPublishedProfile() bool {
	return f.Mode == assignmentCNPGPublishedMode && f.Kubernetes.ManagedQualification && f.Kubernetes.CAFile == "" &&
		f.Kubernetes.TokenFile == "" && f.QualificationActivation == nil && !f.TenantMetrics
}

// Bind observes the live qualification profile for a confirmed assignment
// and joins its CNPG pins to the factory runtime. The installation supplies
// writer credentials, the guard and admission/audit ports. The caller joins
// the independent OpenBao and proof authorities to the same runtime.
func (c *AssignmentDatabaseCNPG) Bind(ctx context.Context, enrollment AssignmentDatabaseOrderRuntimeEnrollment,
	runtime *NativeDatabaseOrderRuntime,
) error {
	if c == nil || c.file.Mode != assignmentCNPGNativeMode || runtime == nil || ctx == nil {
		return dborderowner.ErrInvalid
	}
	binding := enrollment.Binding
	if ctx.Err() != nil || !time.Now().Before(binding.ExpiresAt) {
		return dborderowner.ErrUnavailable
	}
	kube := c.file.Kubernetes
	if !validDatabaseMetadataScope(binding.Scope) || binding.Scope != enrollment.Enrollment.Scope || !jwsv1.ValidID(binding.ClusterID) ||
		(kube.ClusterID != "" && kube.ClusterID != binding.ClusterID) {
		return dborderowner.ErrDenied
	}
	cnpg := runtime.Owner.CNPG
	var probe dborderbridge.NativeDatabaseProviderProbeConfig
	if runtime.ProviderProbe != nil {
		probe = *runtime.ProviderProbe
	}
	if probe.CNPGProfile != nil || cnpg.Plan.ApprovedDirectory != "" || cnpg.Plan.ApprovalKey != nil ||
		cnpg.Plan.Profile != (dbordereffect.CNPGOrderPlanProfile{}) {
		return dborderowner.ErrInvalid
	}
	namespace := c.namespace(binding.Scope, binding.ClusterID)
	if !pinAssignmentDatabaseNamespaces(namespace, &cnpg.Writer.Namespace, &cnpg.Admission.Namespace, &cnpg.Observer.Namespace) ||
		!pinAssignmentDatabaseValue(kube.Origin, &cnpg.Writer.Origin) || !pinAssignmentDatabaseValue(kube.CAFile, &cnpg.Writer.CAFile) ||
		!pinAssignmentDatabaseValue(c.serverPin, &cnpg.Writer.ServerSPKISHA256) ||
		!pinAssignmentDatabaseValue(kube.Timeout.Value(), &cnpg.Writer.Timeout) ||
		!pinAssignmentDatabaseValue(c.file.WebhookName, &cnpg.Observer.WebhookName) {
		return dborderowner.ErrDenied
	}
	reader, err := c.qualificationReader(namespace)
	if err != nil {
		return fmt.Errorf("open assignment CNPG qualification reader: %w", err)
	}
	read, cancel := context.WithDeadline(ctx, binding.ExpiresAt)
	defer cancel()
	if kube.ManagedQualification {
		if err := c.activateQualification(read, reader); err != nil {
			return fmt.Errorf("activate installed CNPG qualification profile: %w", err)
		}
	}
	profile, err := reader.Read(read)
	if err != nil {
		return fmt.Errorf("read installed assignment CNPG qualification profile: %w", err)
	}
	if read.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	if profile.Writer.Username != "system:serviceaccount:prt-iori:iori-controller" ||
		!pinAssignmentDatabaseWriters(profile.Writer, &cnpg.Writer.Writer, &cnpg.Admission.Writer, &cnpg.Observer.Writer) {
		return dborderowner.ErrDenied
	}
	cnpg.Plan = dbordereffect.CNPGOrderPlanConfig{
		Profile: profile, ApprovedDirectory: c.file.ApprovedDirectory, OpenJournal: c.openJournal, ApprovalKey: bytes.Clone(c.approvalKey),
	}
	if profile.MigrationBootstrap {
		cnpg.Plan.ReadMigration, err = c.migrationObservation(reader)
		if err != nil {
			return err
		}
	}
	cnpg.TenantMetrics = c.file.TenantMetrics
	probe.CNPGProfile = reader
	runtime.Owner.CNPG, runtime.ProviderProbe = cnpg, &probe
	return nil
}

func (c *AssignmentDatabaseCNPG) namespace(scope dborderowner.Scope, clusterID string) dbordereffect.NamespaceTarget {
	return dbordereffect.NamespaceTarget{Scope: scope, ClusterID: clusterID,
		Namespace: databaseInfrastructureNamespace, NamespaceUID: c.file.Kubernetes.NamespaceUID}
}

func (c *AssignmentDatabaseCNPG) qualificationActor() dbordereffect.WriterIdentity {
	return dbordereffect.WriterIdentity{Username: c.file.Kubernetes.QualifierUsername, UID: c.file.Kubernetes.QualifierUID}
}

func (c *AssignmentDatabaseCNPG) qualificationReader(namespace dbordereffect.NamespaceTarget) (*dborderbridge.CNPGQualificationProfileReader, error) {
	kube := c.file.Kubernetes
	if c.file.Mode != assignmentCNPGNativeMode || !distinctAssignmentDatabaseFiles(nil, kube.CAFile, kube.TokenFile) {
		return nil, dborderowner.ErrInvalid
	}
	roots, err := LoadRoots(kube.CAFile)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return dborderbridge.NewCNPGQualificationProfileReader(dborderbridge.CNPGQualificationProfileConfig{
		Origin: kube.Origin, CAFile: kube.CAFile, RootCAs: roots, ServerSPKISHA256: c.serverPin, Timeout: kube.Timeout.Value(),
		Credentials: effectTokenFile(kube.TokenFile, true), Namespace: namespace,
		ServerCA: kube.ServerCA, ReadServerCert: c.serverCertificate, Migration: c.file.Migration,
		Actor: c.qualificationActor(), ProfileConfigMap: kube.ProfileConfigMap, ProfileConfigMapUID: kube.ProfileConfigMapUID,
		GuardName: kube.GuardName, LiveWebhookConfig: kube.LiveWebhookConfig, Managed: kube.ManagedQualification,
		CNPGValidatingWebhookConfig: kube.CNPGValidatingWebhookConfig, CNPGMutatingWebhookConfig: kube.CNPGMutatingWebhookConfig,
		OperatorNamespace: kube.OperatorNamespace, OperatorDeployment: kube.OperatorDeployment, OperatorContainer: kube.OperatorContainer,
	})
}

func (c *AssignmentDatabaseCNPG) migrationObservation(reader *dborderbridge.CNPGQualificationProfileReader) (dbordereffect.ReadCNPGMigrationNativeObservation, error) {
	if c.file.Migration == nil || c.migrationMetadata == nil {
		return nil, dborderowner.ErrInvalid
	}
	return reader.MigrationReader(dborderbridge.CNPGQualificationMigrationConfig{
		CNPGMigrationInstallation: *c.file.Migration, ReadClientSecret: c.migrationMetadata,
	})
}
