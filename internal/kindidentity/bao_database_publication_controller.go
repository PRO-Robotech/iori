// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// BaoDatabasePublicationConfig binds an installation-owned controller Pod to
// one provider scope. The confirmation reads the publication and assignment
// from Iori independently of OpenBao and cert-manager.
type BaoDatabasePublicationConfig struct {
	Scope                          dborderowner.Scope
	OpenBaoOrigin, VaultPathPrefix string
	Certificate                    BaoDatabaseCertificateControllerConfig
	Tokens                         *BaoDatabaseEnrollmentTokenSource
	KubernetesCA                   []byte
}

// BaoDatabasePublicationReceipt contains only public facts. The Iori owner
// rechecks its current assignment and order before activating both pins in a
// single transaction through ActivateDatabasePublication.
type BaoDatabasePublicationReceipt struct {
	Key          dborderowner.Key
	SourceDigest string
	Assignment   DatabaseEnrollmentConfirmation
	Metadata     dborderowner.OpenBaoBindingFenceRequest
	Data         dborderowner.OpenBaoDatabaseDataFenceRequest
}

type databasePublicationAttempt struct {
	publication dborderowner.Publication
	pki         BaoDatabaseDataPKIConfig
	certificate BaoDatabaseCertificateControllerConfig
	metadata    DatabaseBindingEnrollmentReconcileConfig
	pin         dborderowner.OpenBaoBindingFenceRequest
	assignment  DatabaseEnrollmentConfirmation
}

// ReconcileBaoDatabasePublication can retry after a partial enrollment.
// No receipt is emitted while cert-manager is issuing the leaf or if an
// authority changes between the metadata and the data registrations.
func ReconcileBaoDatabasePublication(ctx context.Context, cfg BaoDatabasePublicationConfig,
	p dborderowner.Publication,
) (BaoDatabasePublicationReceipt, error) {
	var none BaoDatabasePublicationReceipt
	s, c := cfg.Tokens, cfg.Certificate
	origin, err := ioriclient.NormalizeOrigin(FoundationKubernetesHost)
	if ctx == nil || ctx.Err() != nil || err != nil || s == nil || s.api.client == nil || s.pod.UID != c.PodUID || s.pod.Name != c.PodName ||
		s.apiTokenPath != c.KubernetesTokenFile || s.api.origin.String() != origin {
		return none, dborderowner.ErrInvalid
	}
	// Each phase bounds its own reads and rechecks authority at the point
	// of use. An observation in one phase grants no rights in the next.
	initial, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	a, err := beginDatabasePublication(initial, cfg, p)
	cancel()
	if err != nil {
		return none, err
	}
	var desired DatabaseDataEnrollmentDesired
	var read func(context.Context) (DatabaseDataEnrollmentDesired, error)
	if len(cfg.KubernetesCA) != 0 {
		audience, err := dborderowner.OpenBaoDatabaseDataKubernetesAudience(p.Enrollment.NamespaceID, p.Enrollment.Generation, p.Binding.SourceID)
		if err != nil || !jwsv1.ValidJTI(c.DataReaderUID) {
			return none, dborderowner.ErrInvalid
		}
		desired = DatabaseDataEnrollmentDesired{Publication: a.publication, Kubernetes: dborderowner.OpenBaoDatabaseDataKubernetesIdentity{
			Audience: audience, ServiceAccountUID: c.DataReaderUID,
			KubernetesCASHA256: sha256.Sum256([]byte(strings.TrimSpace(string(cfg.KubernetesCA)))),
		}}
		read = func(context.Context) (DatabaseDataEnrollmentDesired, error) { return desired, nil }
	} else {
		a.pki.KubernetesJWT, err = s.ForDatabaseDataPKI(a.pki, p)
		if err != nil {
			return none, err
		}
		plan, err := ReconcileBaoDatabaseDataPKI(ctx, a.pki, p)
		if err != nil {
			return none, err
		}
		desired, err = ReconcileBaoDatabaseCertificate(ctx, a.certificate, p, plan)
		if err != nil {
			return none, err
		}
		read = func(ctx context.Context) (DatabaseDataEnrollmentDesired, error) {
			return ReadBaoDatabaseCertificateIssuance(ctx, a.certificate, p, plan)
		}
	}
	data := a.dataConfig(read)
	data.KubernetesCA = cfg.KubernetesCA
	data.KubernetesJWT, err = s.ForDataEnrollment(data, desired)
	if err != nil {
		return none, err
	}
	a.metadata.KubernetesJWT, err = s.ForBindingEnrollment(a.metadata, a.pin)
	if err != nil {
		return none, err
	}
	if err := ReconcileBaoDatabaseBindingEnrollment(ctx, a.metadata, a.pin); err != nil {
		return none, err
	}
	entry, err := ReconcileBaoDatabaseDataEnrollment(ctx, data, desired)
	if err != nil {
		return none, err
	}
	closing, stop := context.WithTimeout(ctx, databaseEnrollmentReconcileTimeout)
	defer stop()
	return a.receipt(closing, data, desired, entry)
}

func beginDatabasePublication(ctx context.Context, cfg BaoDatabasePublicationConfig,
	p dborderowner.Publication,
) (databasePublicationAttempt, error) {
	var none databasePublicationAttempt
	c := cfg.Certificate
	if ctx == nil || ctx.Err() != nil || c.Confirm == nil || cfg.Scope != p.Key.Scope || cfg.OpenBaoOrigin != p.Vault.Origin ||
		cfg.VaultPathPrefix+"/"+p.Binding.SourceID != p.Binding.Reference.Path {
		return none, dborderowner.ErrInvalid
	}
	if len(cfg.KubernetesCA) == 0 {
		if _, err := BuildBaoDatabaseDataCertificate(p); err != nil {
			return none, err
		}
	}
	p.PublishedAt = p.PublishedAt.UTC()
	read := dborderowner.OpenBaoBindingRead{Scope: cfg.Scope, Vault: p.Vault,
		Path: strings.Replace(p.Binding.Reference.Path, "/data/", "/subkeys/", 1), Version: p.Binding.Reference.Version}
	pin, err := BaoDatabaseMetadataPin(read, cfg.VaultPathPrefix, p.Enrollment, c.ServerSPKISHA256)
	if err != nil {
		return none, err
	}
	base := BaoDatabaseDataPKIConfig{Scope: cfg.Scope, OpenBaoOrigin: cfg.OpenBaoOrigin, TLSCA: c.OpenBaoTLSCA,
		Anchors: c.Anchors, D5IssuerID: c.D5IssuerID, KubernetesAccessor: c.KubernetesAccessor, ServerSPKISHA256: c.ServerSPKISHA256,
		Confirm: c.Confirm}
	first, err := confirmDatabaseDataPKI(ctx, base, p)
	if err != nil {
		return none, err
	}
	if !ids.IsValid(first.WorkloadServiceAccountID, "sva") || !ids.IsValid(first.WorkloadClientID, "soc") {
		return none, dborderowner.ErrDenied
	}
	// No phase can use a new assignment, workload or WAL generation even
	// when a previous observation has expired. Never reuse its permission.
	c.Confirm = func(ctx context.Context, key dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error) {
		var none BaoDatabaseDataPKIConfirmation
		if key != p.Key {
			return none, dborderowner.ErrDenied
		}
		current, err := confirmDatabaseDataPKI(ctx, base, p)
		if err != nil {
			return none, err
		}
		if !current.sameAssignment(first) || !time.Now().Before(current.ValidUntil) {
			return none, dborderowner.ErrUnavailable
		}
		return BaoDatabaseDataPKIConfirmation{Assignment: current, Publication: p, ServerSPKISHA256: base.ServerSPKISHA256}, nil
	}
	pki := base
	pki.Confirm = c.Confirm
	meta := DatabaseBindingEnrollmentReconcileConfig{Scope: cfg.Scope, OpenBaoOrigin: cfg.OpenBaoOrigin,
		VaultPathPrefix: cfg.VaultPathPrefix, TLSCA: c.OpenBaoTLSCA, ServerSPKISHA256: c.ServerSPKISHA256}
	meta.Confirm = func(ctx context.Context, q dborderowner.OpenBaoBindingFenceRequest) (DatabaseBindingEnrollmentConfirmation, error) {
		if q != pin {
			return DatabaseBindingEnrollmentConfirmation{}, dborderowner.ErrDenied
		}
		current, err := c.Confirm(ctx, p.Key)
		if err != nil {
			return DatabaseBindingEnrollmentConfirmation{}, err
		}
		return DatabaseBindingEnrollmentConfirmation{Assignment: current.Assignment, Pin: pin}, nil
	}
	return databasePublicationAttempt{publication: p, pki: pki, certificate: c, metadata: meta, pin: pin, assignment: first}, nil
}

func (a databasePublicationAttempt) dataConfig(read func(context.Context) (DatabaseDataEnrollmentDesired, error)) DatabaseDataEnrollmentReconcileConfig {
	c := a.certificate
	return DatabaseDataEnrollmentReconcileConfig{Scope: a.pki.Scope, OpenBaoOrigin: a.pki.OpenBaoOrigin,
		VaultPathPrefix: a.metadata.VaultPathPrefix, TLSCA: c.OpenBaoTLSCA, Anchors: c.Anchors, ServerSPKISHA256: c.ServerSPKISHA256,
		Confirm: func(ctx context.Context, key dborderowner.Key) (DatabaseDataEnrollmentConfirmation, error) {
			var none DatabaseDataEnrollmentConfirmation
			if a.publication.Key != key {
				return none, dborderowner.ErrDenied
			}
			issued, err := read(ctx)
			if err != nil {
				return none, err
			}
			issued.Publication.PublishedAt = issued.Publication.PublishedAt.UTC()
			der := decodeKindPKIPEM(issued.CertificatePEM, "CERTIFICATE")
			if issued.Publication != a.publication ||
				(len(der) == 0 && issued.Kubernetes == (dborderowner.OpenBaoDatabaseDataKubernetesIdentity{})) {
				return none, dborderowner.ErrDenied
			}
			current, err := c.Confirm(ctx, key)
			if err != nil {
				return none, err
			}
			confirmation := DatabaseDataEnrollmentConfirmation{Assignment: current.Assignment, Publication: current.Publication,
				ServerSPKISHA256: current.ServerSPKISHA256, CertificateSPKISHA256: issued.CertificateSPKISHA256, Kubernetes: issued.Kubernetes}
			if len(der) != 0 {
				confirmation.CertificateSHA256 = sha256.Sum256(der)
			}
			return confirmation, nil
		}}
}

func (a databasePublicationAttempt) receipt(ctx context.Context, data DatabaseDataEnrollmentReconcileConfig,
	desired DatabaseDataEnrollmentDesired, entry dborderowner.OpenBaoDatabaseDataIssuerEnrollment,
) (BaoDatabasePublicationReceipt, error) {
	var none BaoDatabasePublicationReceipt
	p := a.publication
	plan, err := planDatabaseDataEnrollment(data, desired)
	if err != nil {
		return none, err
	}
	var certificate [sha256.Size]byte
	if plan.certificate != nil {
		certificate = sha256.Sum256(plan.certificate.Raw)
	}
	if entry.SourceID != p.Binding.SourceID || entry.Enrollment != p.Enrollment || entry.Kubernetes != desired.Kubernetes ||
		entry.CertificateSHA256 != certificate || entry.TokenTTL != dborderowner.OpenBaoDatabaseDataMaxTokenTTL ||
		!validDatabaseDataIdentityID(entry.AliasID, p.Enrollment.NamespaceID) || entry.AliasID == entry.EntityID ||
		entry.PolicyVersion < 0 || !entry.PolicyExpiresAt.IsZero() {
		return none, dborderowner.ErrDenied
	}
	pin := dborderowner.OpenBaoDatabaseDataFencePin{Scope: p.Key.Scope, Vault: p.Vault, Path: p.Binding.Reference.Path,
		Role: plan.role.name, ServerSPKISHA256: a.pki.ServerSPKISHA256, Enrollment: entry}
	if _, err := databaseDataProbeRoutes(pin); err != nil {
		return none, err
	}
	current, err := confirmDatabaseDataEnrollment(ctx, data, desired)
	if err != nil {
		return none, err
	}
	valid := plan.limit(current.Assignment.ValidUntil)
	if !current.Assignment.sameAssignment(a.assignment) || current.Publication != p ||
		(plan.certificate != nil && !time.Now().Add(entry.TokenTTL).Before(plan.certificate.NotAfter)) ||
		!time.Now().Before(valid) || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	current.Assignment.ValidUntil = valid
	return BaoDatabasePublicationReceipt{Key: p.Key, SourceDigest: p.SourceDigest, Assignment: current.Assignment,
		Metadata: a.pin, Data: dborderowner.OpenBaoDatabaseDataFenceRequest{Pin: pin}}, nil
}
