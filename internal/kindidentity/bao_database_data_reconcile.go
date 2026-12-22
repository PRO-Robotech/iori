// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// DatabaseDataEnrollmentDesired supplies the exact published order and the
// public client leaf issued by cert-manager for its data reader role.
type DatabaseDataEnrollmentDesired struct {
	Publication           dborderowner.Publication
	CertificatePEM        string
	CertificateSPKISHA256 [sha256.Size]byte
	Kubernetes            dborderowner.OpenBaoDatabaseDataKubernetesIdentity
}

// DatabaseDataEnrollmentConfirmation carries the authoritative publication,
// its active Environment assignment, and the confirmed server and client keys.
type DatabaseDataEnrollmentConfirmation struct {
	Assignment            DatabaseEnrollmentConfirmation
	Publication           dborderowner.Publication
	ServerSPKISHA256      [sha256.Size]byte
	CertificateSHA256     [sha256.Size]byte
	CertificateSPKISHA256 [sha256.Size]byte
	Kubernetes            dborderowner.OpenBaoDatabaseDataKubernetesIdentity
}

// DatabaseDataEnrollmentReconcileConfig binds the platform controller to one
// Environment and its installed OpenBao route.
type DatabaseDataEnrollmentReconcileConfig struct {
	Scope            dborderowner.Scope
	OpenBaoOrigin    string
	VaultPathPrefix  string
	TLSCA            []byte
	Anchors          map[string]string
	KubernetesCA     []byte
	ServerSPKISHA256 [sha256.Size]byte
	// Confirm independently reads the exact WAL-confirmed publication, active
	// assignment and current cert-manager leaf pin on each call. The query's
	// order key selects which records to read.
	Confirm       func(context.Context, dborderowner.Key) (DatabaseDataEnrollmentConfirmation, error)
	KubernetesJWT DatabaseEnrollmentKubernetesJWT
}

type databaseDataEnrollmentPlan struct {
	desired      DatabaseDataEnrollmentDesired
	role         databaseEnrollmentRole
	issuer       *x509.Certificate
	certificate  *x509.Certificate
	policy       string
	delegation   DatabaseEnrollmentDelegation
	kubernetesCA string
}

func (p databaseDataEnrollmentPlan) limit(until time.Time) time.Time {
	if p.certificate != nil {
		return earlierDatabaseEnrollmentDeadline(until, p.certificate.NotAfter)
	}
	return until
}

// ReconcileBaoDatabaseDataEnrollment installs the publication's immutable
// cert profile and the controller's exact data readback roles using the platform
// controller's Kubernetes auth. The result is the public enrollment entry
// consumed by the Guard's data issuer.
func ReconcileBaoDatabaseDataEnrollment(ctx context.Context, cfg DatabaseDataEnrollmentReconcileConfig,
	desired DatabaseDataEnrollmentDesired,
) (dborderowner.OpenBaoDatabaseDataIssuerEnrollment, error) {
	var none dborderowner.OpenBaoDatabaseDataIssuerEnrollment
	if ctx == nil || ctx.Err() != nil || cfg.Confirm == nil || cfg.KubernetesJWT == nil {
		return none, errors.New("OpenBao database data enrollment requires live publication and Kubernetes authorities")
	}
	plan, err := planDatabaseDataEnrollment(cfg, desired)
	if err != nil {
		return none, err
	}
	bao, err := databaseEnrollmentBao(cfg.OpenBaoOrigin, cfg.TLSCA)
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	transport := bao.http.Transport.(*http.Transport)
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != cfg.ServerSPKISHA256 {
			return errors.New("OpenBao database data enrollment server key changed")
		}
		return nil
	}
	return bao.reconcileDatabaseDataEnrollment(ctx, cfg, plan)
}

func (b baoClient) reconcileDatabaseDataEnrollment(ctx context.Context, cfg DatabaseDataEnrollmentReconcileConfig,
	plan databaseDataEnrollmentPlan,
) (dborderowner.OpenBaoDatabaseDataIssuerEnrollment, error) {
	var none dborderowner.OpenBaoDatabaseDataIssuerEnrollment
	ctx, cancel := context.WithTimeout(ctx, databaseEnrollmentReconcileTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	ctx, stop := context.WithDeadline(ctx, plan.limit(deadline))
	defer stop()
	before, err := confirmDatabaseDataEnrollment(ctx, cfg, plan.desired)
	if err != nil {
		return none, err
	}
	checkCurrent := func(ctx context.Context) (time.Time, error) {
		fresh, err := confirmDatabaseDataEnrollment(ctx, cfg, plan.desired)
		if err != nil {
			return time.Time{}, err
		}
		previous, current := before.Assignment, fresh.Assignment
		if !current.sameAssignment(previous) {
			return time.Time{}, errors.New("OpenBao database data enrollment assignment or WAL generation changed")
		}
		return fresh.Assignment.ValidUntil, ctx.Err()
	}
	verifyIssuer := func() error {
		if plan.issuer != nil {
			return b.confirmDatabaseEnrollmentIssuer(ctx, "", plan.issuer)
		}
		return ctx.Err()
	}
	if err := verifyIssuer(); err != nil {
		return none, err
	}
	issuer, err := b.newDatabaseEnrollmentRoleIssuer(ctx, cfg.KubernetesJWT, before.Assignment)
	if err != nil {
		return none, err
	}
	if err := issuer.issue(ctx, []DatabaseEnrollmentKubernetesRole{plan.delegation.Reader, plan.delegation.Writer}, checkCurrent); err != nil {
		return none, err
	}
	reader, readExpiry, err := b.loginDatabaseEnrollment(ctx, cfg.KubernetesJWT, before.Assignment, plan.delegation.Reader)
	if err != nil {
		return none, err
	}
	writer, writeExpiry, err := b.loginDatabaseEnrollment(ctx, cfg.KubernetesJWT, before.Assignment, plan.delegation.Writer)
	if err != nil {
		return none, err
	}
	ctx, expire := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(readExpiry, writeExpiry))
	defer expire()
	verifyAuthority := func() error {
		for _, role := range []DatabaseEnrollmentKubernetesRole{plan.delegation.Reader, plan.delegation.Writer} {
			if err := b.checkDatabaseEnrollmentAuthority(ctx, reader, role); err != nil {
				return err
			}
		}
		return verifyIssuer()
	}
	if err := verifyAuthority(); err != nil {
		return none, err
	}
	entry, err := (databaseEnrollmentClient{baoClient: b, checkWrite: checkCurrent}).provisionDatabaseData(ctx, reader, writer, plan)
	if err != nil {
		return none, err
	}
	if err := verifyAuthority(); err != nil {
		return none, err
	}
	publication := plan.desired.Publication
	probeRoles, err := databaseDataProbeRoles(dborderowner.OpenBaoDatabaseDataFencePin{
		Scope: publication.Key.Scope, Vault: publication.Vault, Path: publication.Binding.Reference.Path, Role: plan.role.name,
		ServerSPKISHA256: cfg.ServerSPKISHA256, Enrollment: entry,
	})
	if err != nil {
		return none, err
	}
	checkProbePublication := func(ctx context.Context) (time.Time, error) {
		if err := b.verifyDatabaseDataRoute(ctx, reader, publication); err != nil {
			return time.Time{}, err
		}
		return checkCurrent(ctx)
	}
	if err := issuer.issue(ctx, probeRoles, checkProbePublication); err != nil {
		return none, err
	}
	return entry, nil
}

func confirmDatabaseDataEnrollment(ctx context.Context, cfg DatabaseDataEnrollmentReconcileConfig,
	desired DatabaseDataEnrollmentDesired,
) (DatabaseDataEnrollmentConfirmation, error) {
	if err := ctx.Err(); err != nil {
		return DatabaseDataEnrollmentConfirmation{}, err
	}
	started := time.Now()
	publication := desired.Publication
	fact, err := cfg.Confirm(ctx, publication.Key)
	kubernetesMatches := fact.Kubernetes == desired.Kubernetes
	certificateMatches := false
	if desired.Kubernetes != (dborderowner.OpenBaoDatabaseDataKubernetesIdentity{}) {
		certificateMatches = fact.CertificateSHA256 == ([sha256.Size]byte{}) && fact.CertificateSPKISHA256 == ([sha256.Size]byte{})
	} else if der := decodeKindPKIPEM(desired.CertificatePEM, "CERTIFICATE"); len(der) != 0 {
		certificateMatches = fact.CertificateSHA256 == sha256.Sum256(der) && fact.CertificateSPKISHA256 == desired.CertificateSPKISHA256
	}
	now := time.Now()
	fact.Publication.PublishedAt = fact.Publication.PublishedAt.UTC()
	publication.PublishedAt = publication.PublishedAt.UTC()
	if err != nil || ctx.Err() != nil || fact.Publication != publication || fact.ServerSPKISHA256 != cfg.ServerSPKISHA256 ||
		!kubernetesMatches || !certificateMatches ||
		!fact.Assignment.valid(publication.Key.Scope, publication.Enrollment.Generation, started, now) {
		return DatabaseDataEnrollmentConfirmation{}, errors.Join(errors.New("OpenBao database data enrollment requires the current confirmed publication and certificate pins"), ctx.Err())
	}
	return fact, nil
}

func planDatabaseDataEnrollment(cfg DatabaseDataEnrollmentReconcileConfig, desired DatabaseDataEnrollmentDesired) (databaseDataEnrollmentPlan, error) {
	var none databaseDataEnrollmentPlan
	p := desired.Publication
	a := p.Key.Scope.Address
	ref := p.Binding.Reference
	source := databaseidentity.SourceID(p.Key.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, p.Key.RequestID)
	namespace := databaseidentity.OpenBaoNamespace(p.Key.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	role, err := dborderowner.OpenBaoDatabaseDataRoleName(p.Enrollment.Generation, p.Binding.SourceID)
	if err != nil || p.Key.Scope != cfg.Scope || source == "" || source != p.Binding.SourceID || p.Vault.Namespace != namespace ||
		p.Vault.Origin != cfg.OpenBaoOrigin || p.Vault.KVMount != databaseBindingMount || p.Vault.AuthMode != vaultkv.AuthProtectedOAuth || p.Vault.Validate() != nil ||
		!p.Enrollment.Valid() || !strings.HasPrefix(cfg.VaultPathPrefix, databaseBindingMount+"/data/") ||
		len(cfg.VaultPathPrefix) <= len(databaseBindingMount+"/data/") || ref.Path != cfg.VaultPathPrefix+"/"+source || !ref.Valid() ||
		ref.Version != "1" || p.Binding.LogicalVersion != "initial" || p.SourceRevision != "1" ||
		!workloaddelivery.ValidMaterialDigest(p.SourceDigest) || !workloaddelivery.ValidMaterialDigest(p.EvidenceDigest) ||
		!jwsv1.ValidJTI(p.AttemptID) || p.PublishedAt.IsZero() || p.PublishedAt.After(time.Now()) || !validDatabaseDataResources(p.Resources) ||
		cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) {
		return none, errors.New("invalid OpenBao database data publication coordinates")
	}
	plan := databaseDataEnrollmentPlan{desired: desired, role: databaseEnrollmentRole{
		name:  role,
		paths: map[string]any{ref.Path: map[string]any{"capabilities": []string{"read"}}},
	}}
	if desired.Kubernetes != (dborderowner.OpenBaoDatabaseDataKubernetesIdentity{}) {
		ca := strings.TrimSpace(string(cfg.KubernetesCA))
		if desired.CertificatePEM != "" || desired.CertificateSPKISHA256 != ([sha256.Size]byte{}) ||
			!desired.Kubernetes.Valid(p.Enrollment.NamespaceID, p.Enrollment.Generation, source) ||
			sha256.Sum256([]byte(ca)) != desired.Kubernetes.KubernetesCASHA256 {
			return none, errors.New("invalid OpenBao database data Kubernetes identity")
		}
		if _, err := openBaoCARoots([]byte(ca), time.Now()); err != nil {
			return none, err
		}
		plan.kubernetesCA = ca
		delete(plan.role.paths, ref.Path)
		plan.role.paths[dborderowner.OpenBaoDatabaseDataKubernetesPolicyPath(ref.Path)] = map[string]any{"capabilities": []string{"read"}}
	} else if err := plan.readCertificate(cfg.Anchors); err != nil {
		return none, err
	}
	policy, err := databaseEnrollmentPolicyDocument(plan.role)
	if err != nil {
		return none, err
	}
	plan.policy = string(policy)
	plan.delegation, err = databaseDataEnrollmentDelegation(plan)
	return plan, err
}

func (plan *databaseDataEnrollmentPlan) readCertificate(anchors map[string]string) error {
	issuer := databaseEnrollmentIssuer(anchors)
	if issuer == nil {
		return errors.New("invalid native D5 certificate issuer")
	}
	desired := plan.desired
	leaf, err := x509.ParseCertificate(decodeKindPKIPEM(desired.CertificatePEM, "CERTIFICATE"))
	now := time.Now()
	if err != nil || leaf.IsCA || !kindPKISubject(leaf.RawSubject, plan.role.name) || !kindPKIP256(leaf.PublicKey) ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) ||
		len(leaf.UnknownExtKeyUsage) != 0 || len(leaf.UnhandledCriticalExtensions) != 0 ||
		!bytes.Equal(leaf.RawIssuer, issuer.RawSubject) || !bytes.Equal(leaf.AuthorityKeyId, issuer.SubjectKeyId) ||
		leaf.CheckSignatureFrom(issuer) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.NotAfter.After(issuer.NotAfter) ||
		sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != desired.CertificateSPKISHA256 {
		return errors.New("invalid public OpenBao database data certificate")
	}
	plan.issuer, plan.certificate = issuer, leaf
	plan.role.certificate = strings.TrimSpace(desired.CertificatePEM)
	return nil
}

func validDatabaseDataResources(r dborderowner.Resources) bool {
	return jwsv1.ValidID(r.ClusterID) && jwsv1.ValidJTI(r.NamespaceUID) && jwsv1.ValidJTI(r.DatabaseClusterUID) &&
		jwsv1.ValidJTI(r.DatabaseUID) && jwsv1.ValidJTI(r.RuntimeRoleUID) && r.DatabaseClusterUID != r.DatabaseUID &&
		r.DatabaseClusterUID != r.RuntimeRoleUID && r.DatabaseUID != r.RuntimeRoleUID
}
