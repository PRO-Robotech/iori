//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func (w *loadedAssignmentInstallationWorkload) openAssignmentDatabaseDirectory(ctx context.Context, cfg assignmentControllerConfig,
	checks *databaseInstallationChecks, admission *http.Server,
) (*http.Server, error) {
	profile := cfg.DatabaseOrderDirectory
	if profile == nil {
		return nil, nil
	}
	if checks == nil || admission == nil || w.databaseAdmission == nil || profile.Listen.Address == admission.Addr {
		return nil, errors.New("assignment database order directory requires a separate listener and installed CNPG admission")
	}
	if checks.registry == nil || checks.bao == nil || w.embedded.effect.Database.DSNFile == "" ||
		w.embedded.effect.Database.CAFile == "" || w.embedded.wal == nil {
		return nil, dborderowner.ErrInvalid
	}
	peerPin, kubePin, err := profile.pins()
	if err != nil {
		return nil, err
	}
	sessions, err := newActiveDatabaseWriterSessions(cfg.InstallationID)
	if err != nil {
		return nil, err
	}
	sessions.enrollments = w.databaseEnrollments
	var reports *DatabaseEnrollmentReports
	if report := profile.EnrollmentReport; report != nil {
		if sessions.enrollments == nil || checks.offerProjection.OpenBaoOrigin != databaseOpenBaoOrigin ||
			(report.EnrollmentVersion != kindidentity.DatabaseEnrollmentKubernetesVersion &&
				(!validMaterialPath(cfg.Iori.Connection.TLS.CertificateFile) || !validMaterialPath(cfg.Iori.Connection.TLS.KeyFile))) {
			return nil, errors.New("database enrollment reports require the installed assignment directory and controller identity")
		}
		reader := assignmentDatabaseEnrollmentReportReader{
			installation: cfg.InstallationID, confirm: sessions.enrollments.confirmCurrent, version: report.EnrollmentVersion,
			projection: checks.offerProjection, readerTokenFile: databaseControllerMount + "database-enrollment-token",
			profileFile: report.OpenBaoProfileFile,
		}
		if report.EnrollmentVersion != kindidentity.DatabaseEnrollmentKubernetesVersion {
			reader.issuerFile = databaseControllerMount + "d5-binding-client.ca.crt"
			reader.client = cfg.Iori.Connection.TLS
		}
		reports, err = newDatabaseEnrollmentReports(cfg.InstallationID, reader.observe, report.EnrollmentVersion)
		if err != nil {
			return nil, err
		}
		if report.EnrollmentVersion == kindidentity.DatabaseEnrollmentKubernetesVersion {
			central, err := w.openDatabaseWriterDirectoryTransport(kubePin, report.PublicPinRecordUID)
			if err != nil {
				return nil, err
			}
			reports.readWitness = func(ctx context.Context, scope dborderowner.Scope, generation string) (kindidentity.BaoDatabaseFoundationAuditWitness, error) {
				var none kindidentity.BaoDatabaseFoundationAuditWitness
				ctx, stop := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
				defer stop()
				transport, err := central(ctx)
				if err != nil {
					return none, err
				}
				read, err := kindidentity.NewDatabaseEnrollmentWitnessClient(cfg.InstallationID, transport)
				if err != nil {
					return none, err
				}
				return read(ctx, scope, generation)
			}
			sessions.activationClient = func(ctx context.Context) (kindidentity.DatabasePublicationActivationPull, kindidentity.DatabasePublicationActivationComplete, error) {
				transport, err := central(ctx)
				if err != nil {
					return nil, nil, err
				}
				return kindidentity.NewDatabasePublicationActivationWriter(cfg.InstallationID, transport)
			}
			sessions.bindingControl = func(ctx context.Context, intent kindidentity.DatabaseBindingControlRequest) (*kindidentity.DatabaseBindingControlResult, error) {
				transport, err := central(ctx)
				if err != nil {
					return nil, err
				}
				read, err := kindidentity.NewDatabaseBindingControlSource(cfg.InstallationID, transport)
				if err != nil {
					return nil, err
				}
				return read(ctx, intent)
			}
			sessions.publicationReader = func(ctx context.Context) (kindidentity.DatabasePublicationReadClaimSource, kindidentity.DatabasePublicationReadCompletion, error) {
				transport, err := central(ctx)
				if err != nil {
					return nil, nil, err
				}
				return kindidentity.NewDatabasePublicationReader(cfg.InstallationID, transport)
			}
		}
	}
	if profile.PublicationActivation != nil {
		if profile.PublicationPeer == nil || sessions.activationClient == nil {
			return nil, errors.New("database publication activation requires the installed central writer directory")
		}
		sessions.activation, err = profile.PublicationActivation.load()
		if err != nil {
			return nil, err
		}
	}
	identities, err := kubeobserve.NewProfileIdentityReader(w.identity)
	if err != nil {
		return nil, err
	}
	startup, cancel := context.WithTimeout(ctx, cfg.Timeout.Value())
	defer cancel()
	target, writer, err := w.confirmCNPGInstallationWriter(startup, cfg.InstallationID, identities)
	if err != nil {
		return nil, err
	}
	if writer != w.databaseAdmissionWriter {
		return nil, errors.New("assignment database directory writer differs from installed CNPG admission")
	}
	kube := w.embedded.effect.Kubernetes
	authorities := dborderbridge.NativeCNPGAuthorities{
		Writer: dbordereffect.CNPGCreateClientConfig{
			Origin: kube.Origin, CAFile: kube.CAFile, ServerSPKISHA256: kubePin, Namespace: target, Writer: writer,
		},
		Observer: dbordereffect.CNPGCreateObserverConfig{WebhookName: profile.CNPGWebhookName},
	}
	offer := &databaseOfferReadiness{}
	// Each slot owns its own pinned reader. Only the first can request a
	// successor so slow observations never multiply enrollment or probes.
	var readers [3]cnpgKindOfferGuard
	var observations []func(context.Context) (time.Time, error)
	for i := range readers {
		reader := &readers[i]
		guard, err := loadNativeCNPGWriterGuardWithReader(profile.GuardConfigFile, authorities, reader.leaseReader)
		if err != nil {
			return nil, err
		}
		checkCNPG := func(ctx context.Context) (time.Time, error) {
			reader.needsRenewal = false
			liveTarget, liveWriter, err := w.confirmCNPGInstallationWriter(ctx, cfg.InstallationID, identities)
			if err != nil || liveTarget != target || liveWriter != writer {
				return time.Time{}, dborderowner.ErrUnavailable
			}
			return guard.Confirm(ctx, target, writer)
		}
		observations = append(observations, offer.checkComponents(checks.checkOfferRegistry, checkCNPG, checks.bao))
	}
	server, err := OpenNativeDatabaseInstallationDirectory(NativeDatabaseInstallationDirectory{
		InstallationID: cfg.InstallationID, offer: offer,
		Provider: NativeDatabaseProviderRuntime{
			Listen: profile.Listen, PeerURI: profile.PeerURI, PeerSPKI: peerPin,
			VaultAudience: w.embedded.local.preparation.material.VaultAudience,
		},
		AdmissionPeer: profile.AdmissionPeer, PublicationPeer: profile.PublicationPeer,
		StatusPeer: profile.StatusPeer, ReadStatus: sessions.databaseStatus, ResolveWriter: sessions.resolve,
	})
	if err != nil {
		return nil, err
	}
	admissionCertificate, err := admission.TLSConfig.GetCertificate(nil)
	if err != nil {
		return nil, err
	}
	admissionPin := sha256.Sum256(admissionCertificate.Leaf.RawSubjectPublicKeyInfo)
	directoryPin := sha256.Sum256(server.TLSConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	var admissionClientPin [sha256.Size]byte
	if profile.AdmissionPeer != nil {
		admissionClientPin, err = profile.AdmissionPeer.pin(NativeDatabaseProviderRuntime{PeerURI: profile.PeerURI, PeerSPKI: peerPin})
		if err != nil {
			return nil, err
		}
	}
	if admissionPin == directoryPin || admissionPin == peerPin || admissionPin == admissionClientPin || admissionClientPin == kubePin {
		return nil, errors.New("assignment database order directory requires identities distinct from CNPG admission")
	}
	if peer := profile.PublicationPeer; peer != nil {
		pin, err := databaseDirectoryPeerFingerprint(peer.PeerURI, peer.PeerSPKISHA256)
		if err != nil {
			return nil, err
		}
		if pin == admissionPin || pin == kubePin || ownerhttp.MatchesPeerURI(admissionCertificate.Leaf, peer.PeerURI) {
			return nil, errors.New("assignment database publication requires an identity distinct from Kubernetes and CNPG admission")
		}
	}
	if peer := profile.StatusPeer; peer != nil {
		pin, err := peer.fingerprint()
		if err != nil {
			return nil, err
		}
		if pin == admissionPin || pin == kubePin || ownerhttp.MatchesPeerURI(admissionCertificate.Leaf, peer.PeerURI) {
			return nil, errors.New("assignment database status requires an identity distinct from Kubernetes and CNPG admission")
		}
	}
	if proof := profile.MigrationProof; proof != nil {
		peers, err := proof.peers()
		if err != nil {
			return nil, err
		}
		// pins() requires PublicationPeer when MigrationProof is enabled.
		publication := profile.PublicationPeer
		pubPin, err := databaseDirectoryPeerFingerprint(publication.PeerURI, publication.PeerSPKISHA256)
		if err != nil {
			return nil, err
		}
		var statusPin [sha256.Size]byte
		var statusURI, admissionURI string
		if other := profile.AdmissionPeer; other != nil {
			admissionURI = other.PeerURI
		}
		if other := profile.StatusPeer; other != nil {
			statusURI = other.PeerURI
			statusPin, err = other.fingerprint()
			if err != nil {
				return nil, err
			}
		}
		previous := []AssignmentDatabaseQualificationPeer{{URI: profile.PeerURI, SPKISHA256: peerPin},
			{URI: statusURI, SPKISHA256: statusPin}}
		for index, peer := range peers {
			pin := peer.SPKISHA256
			if pin == admissionPin || pin == kubePin || pin == admissionClientPin || pin == pubPin ||
				peer.URI == admissionURI || peer.URI == publication.PeerURI ||
				ownerhttp.MatchesPeerURI(admissionCertificate.Leaf, peer.URI) {
				return nil, dborderowner.ErrDenied
			}
			for role, enrolled := range previous {
				if peer.URI != enrolled.URI && pin != enrolled.SPKISHA256 {
					continue
				}
				if role != index || peer != enrolled {
					return nil, dborderowner.ErrDenied
				}
			}
		}
		if err := attachCNPGMigrationDatabaseProof(server, cfg.InstallationID, peers, previous,
			sessions.migrationDatabase, sessions.migrationDatabasePreview); err != nil {
			return nil, err
		}
	}

	if err := w.configureCNPGIngress(cfg, checks); err != nil {
		return nil, err
	}
	if reports != nil {
		sessions.enrollments.reports = reports
	}
	w.databaseWriterSessions = sessions
	checks.reconcileOffer = func(ctx context.Context) {
		defer readers[0].join()
		offer.runWithOverlap(ctx, observations, readers[0].renew)
	}
	return server, nil
}
