// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"errors"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

type assignmentDatabaseOrderDirectory struct {
	Listen                ControllerListener                        `json:"listen"`
	PeerURI               string                                    `json:"peerUri"`
	PeerSPKISHA256        string                                    `json:"peerSpkiSha256"`
	GuardConfigFile       string                                    `json:"guardConfigFile"`
	CNPGWebhookName       string                                    `json:"cnpgWebhookName"`
	KubernetesSPKISHA256  string                                    `json:"kubernetesSpkiSha256"`
	AdmissionPeer         *AssignmentDatabaseAdmissionProviderPeer  `json:"admissionPeer,omitempty"`
	PublicationPeer       *AssignmentDatabasePublicationPeer        `json:"publicationPeer,omitempty"`
	StatusPeer            *AssignmentDatabaseStatusPeer             `json:"statusPeer,omitempty"`
	MigrationProof        *assignmentCNPGMigrationDatabaseAuthority `json:"migrationProof,omitempty"`
	PublicationActivation *AssignmentDatabasePublicationActivation  `json:"publicationActivation,omitempty"`
	EnrollmentReport      *assignmentDatabaseEnrollmentReport       `json:"enrollmentReport,omitempty"`
}

const databaseEnrollmentReportProfileFile = databaseControllerMount + "openbao-profile.json"

// The installation projects the current OpenBao server pin alongside the
// controller's Kubernetes tokens and public OpenBao trust anchors.
type assignmentDatabaseEnrollmentReport struct {
	OpenBaoProfileFile string `json:"openBaoProfileFile"`
	EnrollmentVersion  int    `json:"enrollmentVersion,omitempty"`
	PublicPinRecordUID string `json:"publicPinRecordUid,omitempty"`
}

// AssignmentDatabaseAdmissionProviderPeer enrolls a separate client for the
// read-only provider profile of one Environment on the existing listener.
type AssignmentDatabaseAdmissionProviderPeer struct {
	Address        fenceproof.Address `json:"address"`
	PeerURI        string             `json:"peerUri"`
	PeerSPKISHA256 string             `json:"peerSpkiSha256"`
}

// AssignmentDatabasePublicationPeer enrolls a dedicated controller client to
// use the publication routes for one configured or currently assigned Environment.
type AssignmentDatabasePublicationPeer struct {
	Address             fenceproof.Address `json:"address,omitzero"`
	PeerURI             string             `json:"peerUri"`
	PeerSPKISHA256      string             `json:"peerSpkiSha256"`
	UseActiveAssignment bool               `json:"useActiveAssignment,omitempty"`
}

// AssignmentDatabaseStatusPeer enrolls the Iori API's existing database
// reader identity for the status route on the controller directory listener.
type AssignmentDatabaseStatusPeer struct {
	PeerURI        string `json:"peerUri"`
	PeerSPKISHA256 string `json:"peerSpkiSha256"`
}

func (p AssignmentDatabaseStatusPeer) fingerprint() ([sha256.Size]byte, error) {
	return databaseDirectoryPeerFingerprint(p.PeerURI, p.PeerSPKISHA256)
}

func databaseDirectoryPeerFingerprint(uri, fingerprint string) ([sha256.Size]byte, error) {
	pin, err := ownerFingerprint(fingerprint)
	if err != nil || pin == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(uri) {
		return [sha256.Size]byte{}, dborderowner.ErrInvalid
	}
	return pin, nil
}

func (p AssignmentDatabaseAdmissionProviderPeer) fingerprint() ([sha256.Size]byte, error) {
	return databaseDirectoryPeerFingerprint(p.PeerURI, p.PeerSPKISHA256)
}

func (p AssignmentDatabasePublicationPeer) scope(installation string) dborderowner.Scope {
	return dborderowner.Scope{InstallationID: installation, Address: store.Address(p.Address)}
}

func (p AssignmentDatabasePublicationPeer) allowsWriter(scope dborderowner.Scope, installation string) bool {
	if p.UseActiveAssignment {
		return scope.InstallationID == installation && p.Address == (fenceproof.Address{}) && validDatabaseMetadataScope(scope)
	}
	return scope == p.scope(installation)
}

func (p AssignmentDatabaseAdmissionProviderPeer) pin(metadata NativeDatabaseProviderRuntime) ([sha256.Size]byte, error) {
	pin, err := p.fingerprint()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	if pin == metadata.PeerSPKI || p.PeerURI == metadata.PeerURI {
		return [sha256.Size]byte{}, dborderowner.ErrDenied
	}
	return pin, nil
}

func (p assignmentDatabaseOrderDirectory) pins() (peer, kube [sha256.Size]byte, err error) {
	peer, peerErr := ownerFingerprint(p.PeerSPKISHA256)
	kube, kubeErr := ownerFingerprint(p.KubernetesSPKISHA256)
	if !validListenerAddress(p.Listen.Address) || !validMaterialPath(p.Listen.CertificateFile) ||
		!validMaterialPath(p.Listen.KeyFile) || !validMaterialPath(p.Listen.ClientCAFile) ||
		!ownerhttp.ValidPeerURI(p.PeerURI) || !validMaterialPath(p.GuardConfigFile) || p.CNPGWebhookName == "" ||
		peerErr != nil || kubeErr != nil || peer == ([sha256.Size]byte{}) || kube == ([sha256.Size]byte{}) {
		err = errors.New("invalid assignment database order directory configuration")
	}
	if p.StatusPeer != nil && p.PublicationPeer == nil {
		return peer, kube, errors.New("database order status requires the publication peer for the same assignment")
	}
	if p.MigrationProof != nil && p.PublicationPeer == nil {
		return peer, kube, errors.New("database migration proof requires the publication peer for the same assignment")
	}
	if report := p.EnrollmentReport; report != nil {
		if p.PublicationPeer == nil || report.OpenBaoProfileFile != databaseEnrollmentReportProfileFile {
			err = errors.New("database enrollment reports require a publication peer and the installed OpenBao profile projection")
		} else {
			switch report.EnrollmentVersion {
			case 0, 1:
			case kindidentity.DatabaseEnrollmentKubernetesVersion:
				if !p.PublicationPeer.UseActiveAssignment || p.PublicationPeer.Address != (fenceproof.Address{}) {
					err = errors.New("Kubernetes database enrollment requires the active assignment")
				}
			default:
				err = errors.New("unsupported database enrollment version")
			}
		}
	}
	return peer, kube, err
}

func (w *loadedAssignmentInstallationWorkload) bindDatabaseDirectoryWriter(cfg assignmentControllerConfig,
	runtime *NativeDatabaseOrderRuntime,
) error {
	profile := cfg.DatabaseOrderDirectory
	if profile == nil {
		if runtime.ProviderProbe != nil {
			return dborderowner.ErrInvalid
		}
		return nil
	}
	if runtime.ProviderProbe == nil || w.databaseWriterSessions == nil {
		return dborderowner.ErrInvalid
	}
	cnpg := &runtime.Owner.CNPG
	_, kubePin, err := profile.pins()
	if err != nil {
		return err
	}
	if cnpg.Guard != nil || (runtime.GuardConfigFile != "" && runtime.GuardConfigFile != profile.GuardConfigFile) ||
		cnpg.Writer.ServerSPKISHA256 != kubePin || cnpg.Observer.WebhookName != profile.CNPGWebhookName {
		return dborderowner.ErrDenied
	}
	runtime.GuardConfigFile = profile.GuardConfigFile
	publication := profile.PublicationPeer != nil && profile.PublicationPeer.allowsWriter(runtime.Owner.Registry.Scope, cfg.InstallationID)
	runtime.activeWriter = &activeDatabaseWriterRegistration{
		sessions: w.databaseWriterSessions, probe: *runtime.ProviderProbe,
		vaultAudience: w.embedded.local.preparation.material.VaultAudience,
		publication:   publication,
		status:        profile.StatusPeer != nil && publication,
	}
	if publication {
		runtime.activeWriter.migration = profile.MigrationProof
	}
	runtime.ProviderProbe = nil
	return nil
}
