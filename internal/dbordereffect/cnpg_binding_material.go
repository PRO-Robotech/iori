// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

var (
	ErrUnresolvedCNPGMaterial = fmt.Errorf("%w: CNPG binding material unresolved", dborderowner.ErrUnavailable)
	cnpgSQLName               = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
)

// CNPGMaterialTarget is the provider's frozen CNPG target. ServerTrust selects
// the account CA and leaf Secret when the plan uses external server trust.
type CNPGMaterialTarget struct {
	ClusterName, DatabaseName, RuntimeRoleName string
	Database, DatabaseOwner, RuntimeRole       string
	ServerTrust                                CNPGAccountServerTrust
}

// CNPGMaterialOrder is resolved from the admitted order, frozen provider plan
// and WAL-confirmed resource pin. No field is derived from the signing request.
type CNPGMaterialOrder struct {
	Accepted           dborderowner.AcceptedOrder
	Pin                dborderowner.ResourceAttestation
	ProviderPlanDigest string
	Target             CNPGMaterialTarget
}

// CNPGMaterialItem selects a literal Kubernetes item with an optional
// already-pinned UID. The mutable resourceVersion is opaque.
type CNPGMaterialItem struct {
	Name, UID string
}

type CNPGMaterialRevision struct {
	Item            CNPGMaterialItem
	ResourceVersion string
}

type CNPGMaterialQuery struct {
	Namespace                      NamespaceTarget
	Cluster, Database, RuntimeRole CNPGMaterialItem
	PasswordSecret, CASecret       string
	CASecretUID                    string
	TLSSecret                      CNPGMaterialItem
}

type CNPGMaterialObject struct {
	Revision   CNPGMaterialRevision
	Namespace  string
	Generation int64
	Deleting   bool
	SpecDigest string `json:",omitempty"`
}

type CNPGMaterialCluster struct {
	CNPGMaterialObject
	Ready                                   bool
	ReadyGeneration                         int64
	Primary                                 string
	SpecServerCASecret, SpecServerTLSSecret string
	ServerCASecret, ServerTLSSecret         string // status.certificates
	OperatorGeneratedServerCA               bool
}

type CNPGMaterialDatabase struct {
	CNPGMaterialObject
	ClusterName, Name, Owner string
	Applied                  bool
	ObservedGeneration       int64
}

type CNPGMaterialRole struct {
	CNPGMaterialObject
	ClusterName, Name                     string
	Login, Privileged, Applied, Generated bool
	ObservedGeneration                    int64
	PasswordSecret, PasswordVersion       string
	PasswordExpiry                        time.Time
}

// CNPGMaterialSecret is native metadata only. Controller is populated only
// from a single, unambiguous Kubernetes controller reference.
type CNPGMaterialSecret struct {
	Revision             CNPGMaterialRevision
	Namespace, Type      string
	Controller           CNPGMaterialItem
	ControllerAPIVersion string
	ControllerKind       string
	Deleting             bool
}

type CNPGMaterialCurrent struct {
	Namespace                           NamespaceTarget
	Reader                              WriterIdentity
	Cluster                             CNPGMaterialCluster
	Database                            CNPGMaterialDatabase
	RuntimeRole                         CNPGMaterialRole
	PasswordSecret, CASecret, TLSSecret CNPGMaterialSecret
	MeasuredAt                          time.Time
}

type CNPGMaterialSecretQuery struct {
	Namespace                           NamespaceTarget
	PasswordSecret, CASecret, TLSSecret CNPGMaterialRevision
}

// CNPGMaterialSecrets transfers ownership of these bytes to the authority.
// The returned revisions describe the same snapshots as the values. An
// enrolled reader returns only username, password, ca.crt and, for an account
// TLS Secret, tls.crt. It must keep ca.key and tls.key inside the native reader.
type CNPGMaterialSecrets struct {
	Query                CNPGMaterialSecretQuery
	Reader               WriterIdentity
	MeasuredAt           time.Time
	Username             []byte `json:"-"`
	Password             []byte `json:"-"`
	PublicCA             []byte `json:"-"`
	PublicTLSCertificate []byte `json:"-"`
}

func (CNPGMaterialSecrets) String() string     { return "[CNPG material redacted]" }
func (s CNPGMaterialSecrets) GoString() string { return s.String() }

// CNPGMaterialProbe supplies the exact TLS config and login DSN to a trusted
// in-process SQL verifier. It must use these roots, verify the DNS server name,
// omit fallback, require SCRAM password authentication, and use a fresh
// connection to read all three SQL identities and pg_is_in_recovery() on that
// same verified session. When ServerLeafDERSHA256 is set, the verifier must
// verify the exact leaf fingerprint before authentication and return the
// fingerprint and chain expiry of the same physical session.
type CNPGMaterialProbe struct {
	DSN                  string      `json:"-"`
	TLS                  *tls.Config `json:"-"`
	RequireAuth          string
	ServerLeafDERSHA256  string
	VerifyApplicationACL bool
	MigrationBootstrap   bool
}

func (CNPGMaterialProbe) String() string     { return "[CNPG material probe redacted]" }
func (p CNPGMaterialProbe) GoString() string { return p.String() }

type CNPGMaterialSQLIdentity struct {
	Database, SessionUser, CurrentUser string
	Primary                            bool
	ServerLeafDERSHA256                string
	ServerTLSValidUntil                time.Time
}

// CNPGMaterialSourceProof identifies the current, operator-protected native
// revisions used for signing. It contains no DSN, password or CA bytes.
// Signers must cap the permit's expiration at ValidUntil.
type CNPGMaterialSourceProof struct {
	Order                               dborderowner.EffectOrder
	ProviderPlanDigest                  string
	Namespace                           NamespaceTarget
	Target                              CNPGMaterialTarget
	Reader                              WriterIdentity
	Cluster, Database, RuntimeRole      CNPGMaterialRevision
	PasswordSecret, CASecret, TLSSecret CNPGMaterialRevision
	ObservedAt, ValidUntil              time.Time
}

// CNPGAccountPKIWriterAttestation identifies the authenticated source of the
// exact account CA and server TLS Secret revisions.
type CNPGAccountPKIWriterAttestation struct {
	CASecret, TLSSecret             CNPGMaterialRevision
	CASecretWriter, TLSSecretWriter WriterIdentity
}

// CNPGMaterialWriterApproval bounds use of values read by the independent
// authority after it authenticated the writers and exact native revisions.
type CNPGMaterialWriterApproval struct {
	ValidUntil time.Time
	AccountPKI CNPGAccountPKIWriterAttestation
}

// CNPGMaterialReadSession contains one short-lived reader for a single
// WAL-confirmed order. Keep all reads of its revisions on the same identity.
type CNPGMaterialReadSession struct {
	Reader              WriterIdentity
	ValidUntil          time.Time
	ReadCurrent         func(context.Context, CNPGMaterialQuery) (CNPGMaterialCurrent, error)
	ReadVerifiedSecrets func(context.Context, CNPGMaterialSourceProof) (CNPGMaterialSecrets, CNPGMaterialWriterApproval, error)
}

type OpenCNPGMaterialReadSession func(context.Context, dborderowner.EffectOrder, CNPGMaterialQuery) (CNPGMaterialReadSession, error)

// CNPGMaterialConfig enrolls authority ports. ReadCurrent and ReadSecrets
// originate on the authenticated installed API server and return fresh,
// uncached reads. They decode native kind, namespace, deletion, status and
// ownership before returning. RuntimeRole.PasswordVersion comes from the
// unique True PasswordSecretChange condition, whose message is the observed
// Secret resourceVersion. Privileged includes any administrative role
// attributes forbidden by the frozen runtime role.
// VerifyWriters authenticates and protects the exact CNPG Cluster, Database,
// RuntimeRole, generated password and, when applicable, generated CA
// revisions. VerifyAccountPKIWriters is required for account trust. It
// independently authenticates and protects the CA and TLS Secret revisions
// under the installed PKI policy for the frozen account and names. Return an
// error if exact source or writer protection cannot be established. Owner
// references, labels and managedFields alone do not authenticate a writer.
type CNPGMaterialConfig struct {
	Namespace               NamespaceTarget
	Reader                  WriterIdentity
	VerifyNamespace         VerifyNamespace
	OpenRead                OpenCNPGMaterialReadSession
	ReadOrder               func(context.Context, dborderowner.EffectOrder) (CNPGMaterialOrder, error)
	ReadCurrent             func(context.Context, CNPGMaterialQuery) (CNPGMaterialCurrent, error)
	ReadSecrets             func(context.Context, CNPGMaterialSecretQuery) (CNPGMaterialSecrets, error)
	VerifyWriters           func(context.Context, CNPGMaterialSourceProof) (bool, error)
	VerifyAccountPKIWriters func(context.Context, CNPGMaterialSourceProof) (CNPGAccountPKIWriterAttestation, error)
	VerifyPostgres          func(context.Context, CNPGMaterialProbe) (CNPGMaterialSQLIdentity, error)
}

type CNPGMaterialAuthority struct{ cfg CNPGMaterialConfig }

func NewCNPGMaterialAuthority(cfg CNPGMaterialConfig) (*CNPGMaterialAuthority, error) {
	if !observedNamespaceValid(cfg.Namespace) || cfg.VerifyNamespace == nil || cfg.ReadOrder == nil || cfg.VerifyPostgres == nil {
		return nil, dborderowner.ErrInvalid
	}
	if cfg.OpenRead == nil {
		if !validMaterialReader(cfg.Reader) || cfg.ReadCurrent == nil || cfg.ReadSecrets == nil || cfg.VerifyWriters == nil {
			return nil, dborderowner.ErrInvalid
		}
	} else if cfg.Reader != (WriterIdentity{}) || cfg.ReadCurrent != nil || cfg.ReadSecrets != nil ||
		cfg.VerifyWriters != nil || cfg.VerifyAccountPKIWriters != nil {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGMaterialAuthority{cfg}, nil
}

func validMaterialReader(reader WriterIdentity) bool {
	return principal.MatchString(reader.Username) && jwsv1.ValidJTI(reader.UID)
}

func (a *CNPGMaterialAuthority) readSession(ctx context.Context, order dborderowner.EffectOrder,
	query CNPGMaterialQuery,
) (CNPGMaterialReadSession, error) {
	cfg := a.cfg
	if cfg.OpenRead == nil {
		return CNPGMaterialReadSession{Reader: cfg.Reader, ReadCurrent: cfg.ReadCurrent, ReadVerifiedSecrets: a.readLocallyVerifiedSecrets}, nil
	}
	reads, err := cfg.OpenRead(ctx, order, query)
	if err != nil || ctx.Err() != nil || !validMaterialReader(reads.Reader) || reads.ReadCurrent == nil || reads.ReadVerifiedSecrets == nil ||
		!time.Now().Before(reads.ValidUntil) {
		return CNPGMaterialReadSession{}, ErrUnresolvedCNPGMaterial
	}
	return reads, nil
}

func (a *CNPGMaterialAuthority) readLocallyVerifiedSecrets(ctx context.Context, proof CNPGMaterialSourceProof) (
	CNPGMaterialSecrets, CNPGMaterialWriterApproval, error,
) {
	var none CNPGMaterialSecrets
	var approval CNPGMaterialWriterApproval
	cfg := a.cfg
	protected, err := cfg.VerifyWriters(ctx, proof)
	if err != nil || !protected || ctx.Err() != nil {
		return none, approval, ErrUnresolvedCNPGMaterial
	}
	if proof.Target.ServerTrust != (CNPGAccountServerTrust{}) {
		approval.AccountPKI, err = cfg.VerifyAccountPKIWriters(ctx, proof)
		if err != nil || approval.AccountPKI != proof.AccountPKIWriters() || ctx.Err() != nil {
			return none, CNPGMaterialWriterApproval{}, ErrUnresolvedCNPGMaterial
		}
	}
	material, err := cfg.ReadSecrets(ctx, proof.SecretQuery())
	return material, approval, err
}

func (p CNPGMaterialSourceProof) AccountPKIWriters() CNPGAccountPKIWriterAttestation {
	if p.Target.ServerTrust == (CNPGAccountServerTrust{}) {
		return CNPGAccountPKIWriterAttestation{}
	}
	return CNPGAccountPKIWriterAttestation{CASecret: p.CASecret, TLSSecret: p.TLSSecret,
		CASecretWriter: p.Target.ServerTrust.CASecretWriter, TLSSecretWriter: p.Target.ServerTrust.TLSSecretWriter}
}

func (p CNPGMaterialSourceProof) SecretQuery() CNPGMaterialSecretQuery {
	return CNPGMaterialSecretQuery{Namespace: p.Namespace, PasswordSecret: p.PasswordSecret, CASecret: p.CASecret, TLSSecret: p.TLSSecret}
}

// SourceProof binds the current snapshot to the admitted order without
// transferring any credential values.
func (c CNPGMaterialCurrent) SourceProof(order dborderowner.EffectOrder, planDigest string, target CNPGMaterialTarget,
	query CNPGMaterialQuery,
) (CNPGMaterialSourceProof, error) {
	if !workloaddelivery.ValidMaterialDigest(planDigest) || c.MeasuredAt.IsZero() || !c.matches(query, target, c.Reader, time.Now()) {
		return CNPGMaterialSourceProof{}, ErrUnresolvedCNPGMaterial
	}
	return CNPGMaterialSourceProof{Order: order, ProviderPlanDigest: planDigest, Namespace: c.Namespace, Target: target, Reader: c.Reader,
		Cluster: c.Cluster.Revision, Database: c.Database.Revision, RuntimeRole: c.RuntimeRole.Revision,
		PasswordSecret: c.PasswordSecret.Revision, CASecret: c.CASecret.Revision, TLSSecret: c.TLSSecret.Revision, ObservedAt: c.MeasuredAt}, nil
}

// VerifyClaim checks the signer's exact binding claim without exposing the
// approved values. The broker fingerprint is recomputed from protected native
// material, independently of any candidate values submitted to the broker.
func (a *CNPGMaterialAuthority) VerifyClaim(ctx context.Context, broker *OpenBaoBroker, claim OpenBaoBindingClaim) (CNPGMaterialSourceProof, error) {
	if a == nil || broker == nil || ctx.Err() != nil {
		return CNPGMaterialSourceProof{}, ErrUnresolvedCNPGMaterial
	}
	intent := claim.Request.Intent
	target, descriptor, err := broker.prepare(intent.Order)
	if err != nil || target != claim.Target || intent.Operation != descriptor.Operation ||
		intent.TargetDigest != descriptor.TargetDigest || intent.PlanDigest != descriptor.PlanDigest ||
		intent.Principal != descriptor.Principal || intent.PrincipalUID != descriptor.PrincipalUID ||
		!jwsv1.ValidJTI(claim.Request.RequestID) || !workloaddelivery.ValidMaterialDigest(intent.BindingPayloadDigest) {
		return CNPGMaterialSourceProof{}, dborderowner.ErrDenied
	}
	values, proof, err := a.read(ctx, intent.Order, intent.ProviderPlanDigest)
	if err != nil {
		return CNPGMaterialSourceProof{}, err
	}
	digest, err := broker.BindingPayloadDigest(intent.Order, values)
	if err != nil || ctx.Err() != nil || !time.Now().Before(proof.ValidUntil) {
		return CNPGMaterialSourceProof{}, ErrUnresolvedCNPGMaterial
	}
	if subtle.ConstantTimeCompare([]byte(digest), []byte(intent.BindingPayloadDigest)) != 1 {
		return CNPGMaterialSourceProof{}, dborderowner.ErrDenied
	}
	return proof, nil
}

func (a *CNPGMaterialAuthority) read(ctx context.Context, order dborderowner.EffectOrder, planDigest string) (OpenBaoBindingValues, CNPGMaterialSourceProof, error) {
	var noValues OpenBaoBindingValues
	var noProof CNPGMaterialSourceProof
	cfg := a.cfg
	if order.Key.Scope != cfg.Namespace.Scope || !dnsLabel.MatchString(order.Key.RequestID) ||
		!jwsv1.ValidJTI(order.AttemptID) || !jwsv1.ValidJTI(order.DecisionID) || !workloaddelivery.ValidMaterialDigest(planDigest) {
		return noValues, noProof, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, maxOpenBaoBindingTTL)
	defer cancel()
	enrolled, err := cfg.ReadOrder(ctx, order)
	if err != nil || ctx.Err() != nil {
		return noValues, noProof, ErrUnresolvedCNPGMaterial
	}
	query, ok := materialQuery(cfg.Namespace, order, planDigest, enrolled)
	if !ok {
		return noValues, noProof, dborderowner.ErrDenied
	}
	trust := enrolled.Target.ServerTrust
	accountPKI := trust != (CNPGAccountServerTrust{})
	if accountPKI && cfg.OpenRead == nil && cfg.VerifyAccountPKIWriters == nil {
		return noValues, noProof, ErrUnresolvedCNPGMaterial
	}
	if err := cfg.VerifyNamespace(ctx, cfg.Namespace); err != nil || ctx.Err() != nil {
		return noValues, noProof, ErrUnresolvedCNPGMaterial
	}

	reads, err := a.readSession(ctx, order, query)
	if err != nil {
		return noValues, noProof, err
	}
	if !reads.ValidUntil.IsZero() {
		var stop context.CancelFunc
		ctx, stop = context.WithDeadline(ctx, reads.ValidUntil)
		defer stop()
	}
	started := time.Now()
	current, err := reads.ReadCurrent(ctx, query)
	now := time.Now()
	if err != nil || ctx.Err() != nil || !freshMaterialRead(current.MeasuredAt, started, now) ||
		!current.matches(query, enrolled.Target, reads.Reader, now) {
		return noValues, noProof, ErrUnresolvedCNPGMaterial
	}
	proof := CNPGMaterialSourceProof{
		Order: order, ProviderPlanDigest: planDigest, Namespace: query.Namespace, Target: enrolled.Target, Reader: reads.Reader,
		Cluster: current.Cluster.Revision, Database: current.Database.Revision, RuntimeRole: current.RuntimeRole.Revision,
		PasswordSecret: current.PasswordSecret.Revision, CASecret: current.CASecret.Revision, TLSSecret: current.TLSSecret.Revision,
		ObservedAt: current.MeasuredAt,
	}
	started = time.Now()
	material, approval, err := reads.ReadVerifiedSecrets(ctx, proof)
	defer clear(material.Password)
	if err != nil || ctx.Err() != nil || approval.AccountPKI != proof.AccountPKIWriters() ||
		material.Query != proof.SecretQuery() || material.Reader != reads.Reader ||
		!freshMaterialRead(material.MeasuredAt, started, time.Now()) ||
		!bytes.Equal(material.Username, []byte(enrolled.Target.RuntimeRole)) || !validCNPGPassword(material.Password) {
		return noValues, noProof, ErrUnresolvedCNPGMaterial
	}
	writerUntil := approval.ValidUntil
	if cfg.OpenRead != nil {
		if !time.Now().Before(writerUntil) {
			return noValues, noProof, ErrUnresolvedCNPGMaterial
		}
		var stop context.CancelFunc
		ctx, stop = context.WithDeadline(ctx, writerUntil)
		defer stop()
	}
	values, probe, certificateExpiry, err := cnpgMaterialBinding(proof, material)
	if err != nil {
		return noValues, noProof, err
	}
	identity, err := cfg.VerifyPostgres(ctx, probe)
	if err != nil || ctx.Err() != nil || !identity.Primary || identity.Database != enrolled.Target.Database ||
		identity.SessionUser != enrolled.Target.RuntimeRole || identity.CurrentUser != enrolled.Target.RuntimeRole ||
		identity.ServerLeafDERSHA256 != probe.ServerLeafDERSHA256 ||
		(probe.ServerLeafDERSHA256 != "" && !time.Now().Before(identity.ServerTLSValidUntil)) {
		return noValues, noProof, ErrUnresolvedCNPGMaterial
	}

	// Reconfirm all source revisions around the SQL probe. A rotation,
	// namespace replacement or reconciliation change warrants a fresh attempt.
	started = time.Now()
	final, err := reads.ReadCurrent(ctx, query)
	finalAt := time.Now()
	if err != nil || ctx.Err() != nil || !freshMaterialRead(final.MeasuredAt, started, finalAt) {
		return noValues, noProof, ErrUnresolvedCNPGMaterial
	}
	final.MeasuredAt = current.MeasuredAt
	if final != current {
		return noValues, noProof, ErrUnresolvedCNPGMaterial
	}
	if err := cfg.VerifyNamespace(ctx, cfg.Namespace); err != nil || ctx.Err() != nil {
		return noValues, noProof, ErrUnresolvedCNPGMaterial
	}
	proof.ObservedAt = finalAt
	proof.ValidUntil = finalAt.Add(maxOpenBaoBindingTTL)
	for _, expiry := range []time.Time{current.RuntimeRole.PasswordExpiry, certificateExpiry, identity.ServerTLSValidUntil, reads.ValidUntil, writerUntil} {
		if !expiry.IsZero() && expiry.Before(proof.ValidUntil) {
			proof.ValidUntil = expiry
		}
	}
	if !time.Now().Before(proof.ValidUntil) {
		return noValues, noProof, ErrUnresolvedCNPGMaterial
	}
	return values, proof, nil
}

func cnpgMaterialBinding(source CNPGMaterialSourceProof, material CNPGMaterialSecrets) (OpenBaoBindingValues, CNPGMaterialProbe, time.Time, error) {
	var noValues OpenBaoBindingValues
	var noProbe CNPGMaterialProbe
	target := source.Target
	if material.Query != source.SecretQuery() || material.Reader != source.Reader ||
		!bytes.Equal(material.Username, []byte(target.RuntimeRole)) || !validCNPGPassword(material.Password) {
		return noValues, noProbe, time.Time{}, ErrUnresolvedCNPGMaterial
	}
	checkedAt := time.Now()
	publicCA, cert, ok := publicCNPGCA(material.PublicCA, checkedAt)
	if !ok {
		return noValues, noProbe, time.Time{}, ErrUnresolvedCNPGMaterial
	}
	host := target.ClusterName + "-rw." + source.Namespace.Namespace + ".svc"
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	trust := target.ServerTrust
	accountPKI := trust != (CNPGAccountServerTrust{})
	validUntil := cert.NotAfter
	var leafDigest string
	if accountPKI {
		if cnpgCertificateDigest(cert) != trust.RootDERSHA256 {
			return noValues, noProbe, time.Time{}, ErrUnresolvedCNPGMaterial
		}
		var leafExpiry time.Time
		leafDigest, leafExpiry, ok = cnpgPublicServerCertificate(material.PublicTLSCertificate, host, roots, checkedAt)
		if !ok {
			return noValues, noProbe, time.Time{}, ErrUnresolvedCNPGMaterial
		}
		validUntil = earlierOpenBaoTime(validUntil, leafExpiry)
	} else if len(material.PublicTLSCertificate) != 0 {
		return noValues, noProbe, time.Time{}, ErrUnresolvedCNPGMaterial
	}
	endpoint := url.URL{Scheme: "postgresql", Host: net.JoinHostPort(host, "5432"), Path: "/" + target.Database,
		User:     url.UserPassword(target.RuntimeRole, string(material.Password)),
		RawQuery: url.Values{"connect_timeout": {"5"}, "sslmode": {"verify-full"}}.Encode(),
	}
	values := OpenBaoBindingValues{CA: publicCA, DSN: endpoint.String()}
	probe := CNPGMaterialProbe{DSN: values.DSN, RequireAuth: "scram-sha-256", ServerLeafDERSHA256: leafDigest, VerifyApplicationACL: accountPKI,
		MigrationBootstrap: accountPKI && target.DatabaseOwner == cnpgMigrationDatabaseOwner,
		TLS:                &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}}
	return values, probe, validUntil, nil
}

func materialQuery(namespace NamespaceTarget, order dborderowner.EffectOrder, planDigest string, enrolled CNPGMaterialOrder) (CNPGMaterialQuery, bool) {
	accepted, pin, target := enrolled.Accepted, enrolled.Pin, enrolled.Target
	resources := pin.Resources
	if accepted.Key != order.Key || accepted.AttemptID != order.AttemptID || accepted.DecisionID != order.DecisionID ||
		accepted.Class != spec.DatabaseClassPostgresSmall || !workloaddelivery.ValidMaterialDigest(accepted.EvidenceDigest) ||
		accepted.AcceptedAt.IsZero() || accepted.AcceptedAt.After(time.Now()) || enrolled.ProviderPlanDigest != planDigest ||
		pin.Key != order.Key || pin.AttemptID != order.AttemptID || resources.ClusterID != namespace.ClusterID || resources.NamespaceUID != namespace.NamespaceUID ||
		!distinctMaterialUIDs(namespace.NamespaceUID, resources.DatabaseClusterUID, resources.DatabaseUID, resources.RuntimeRoleUID) ||
		!dnsLabel.MatchString(target.ClusterName+"-rw") || !objectName(target.DatabaseName) || !objectName(target.RuntimeRoleName+"-password") ||
		!cnpgSQLName.MatchString(target.Database) || !cnpgSQLName.MatchString(target.DatabaseOwner) ||
		!cnpgSQLName.MatchString(target.RuntimeRole) || target.RuntimeRole == target.DatabaseOwner {
		return CNPGMaterialQuery{}, false
	}
	query := CNPGMaterialQuery{
		Namespace: namespace, Cluster: CNPGMaterialItem{Name: target.ClusterName, UID: resources.DatabaseClusterUID},
		Database:       CNPGMaterialItem{Name: target.DatabaseName, UID: resources.DatabaseUID},
		RuntimeRole:    CNPGMaterialItem{Name: target.RuntimeRoleName, UID: resources.RuntimeRoleUID},
		PasswordSecret: target.RuntimeRoleName + "-password", CASecret: target.ClusterName + "-ca",
	}
	trust := target.ServerTrust
	if trust != (CNPGAccountServerTrust{}) {
		if !trust.CNPGAccountCAEnrollment.valid(namespace) ||
			trust.ServerDNS != target.ClusterName+"-rw."+namespace.Namespace+".svc" ||
			trust.TLSSecret.Name != target.ClusterName+cnpgAccountServerTLSSecretSuffix || !objectName(trust.TLSSecret.Name) ||
			trust.CASecret.Name == query.CASecret || trust.CASecret.Name == query.PasswordSecret || trust.CASecret.Name == trust.TLSSecret.Name ||
			!distinctMaterialUIDs(namespace.NamespaceUID, resources.DatabaseClusterUID, resources.DatabaseUID, resources.RuntimeRoleUID,
				trust.CASecret.UID, trust.TLSSecret.UID) {
			return CNPGMaterialQuery{}, false
		}
		query.CASecret, query.CASecretUID = trust.CASecret.Name, trust.CASecret.UID
		query.TLSSecret = trust.TLSSecret
	}
	return query, true
}

func (c CNPGMaterialCurrent) matches(q CNPGMaterialQuery, t CNPGMaterialTarget, reader WriterIdentity, now time.Time) bool {
	cluster, database, role := c.Cluster, c.Database, c.RuntimeRole
	return c.Namespace == q.Namespace && c.Reader == reader &&
		cluster.CNPGMaterialObject.matches(q.Cluster, q.Namespace.Namespace) && cluster.Ready &&
		cluster.ReadyGeneration == cluster.Generation && dnsLabel.MatchString(cluster.Primary) &&
		c.serverTrustMatches(q) &&
		database.CNPGMaterialObject.matches(q.Database, q.Namespace.Namespace) && database.Applied &&
		database.ObservedGeneration == database.Generation && database.ClusterName == q.Cluster.Name &&
		database.Name == t.Database && database.Owner == t.DatabaseOwner &&
		role.CNPGMaterialObject.matches(q.RuntimeRole, q.Namespace.Namespace) && role.Applied &&
		role.ObservedGeneration == role.Generation && role.ClusterName == q.Cluster.Name &&
		role.Name == t.RuntimeRole && role.Login && !role.Privileged && role.Generated &&
		role.PasswordSecret == q.PasswordSecret && role.PasswordVersion == c.PasswordSecret.Revision.ResourceVersion &&
		(role.PasswordExpiry.IsZero() || now.Before(role.PasswordExpiry)) &&
		c.PasswordSecret.matches(q.Namespace.Namespace, q.PasswordSecret, "kubernetes.io/basic-auth", "DatabaseRole", q.RuntimeRole) &&
		distinctMaterialUIDs(q.Namespace.NamespaceUID, q.Cluster.UID, q.Database.UID, q.RuntimeRole.UID,
			c.PasswordSecret.Revision.Item.UID, c.CASecret.Revision.Item.UID)
}

func (c CNPGMaterialCurrent) serverTrustMatches(q CNPGMaterialQuery) bool {
	cluster := c.Cluster
	namespace := q.Namespace.Namespace
	if q.TLSSecret == (CNPGMaterialItem{}) {
		return cluster.OperatorGeneratedServerCA && cluster.ServerCASecret == q.CASecret &&
			c.CASecret.matches(namespace, q.CASecret, "Opaque", "Cluster", q.Cluster) && c.TLSSecret == (CNPGMaterialSecret{})
	}
	return !cluster.OperatorGeneratedServerCA && cluster.SpecServerCASecret == q.CASecret && cluster.ServerCASecret == q.CASecret &&
		cluster.SpecServerTLSSecret == q.TLSSecret.Name && cluster.ServerTLSSecret == q.TLSSecret.Name &&
		c.CASecret.matchesNativeSecret(namespace, CNPGMaterialItem{Name: q.CASecret, UID: q.CASecretUID}, "Opaque") &&
		c.TLSSecret.matchesNativeSecret(namespace, q.TLSSecret, "kubernetes.io/tls") &&
		c.PasswordSecret.Revision.Item.UID != q.TLSSecret.UID
}

func (m CNPGMaterialObject) matches(item CNPGMaterialItem, namespace string) bool {
	return m.Namespace == namespace && m.Revision.Item == item && validMaterialRV(m.Revision.ResourceVersion) &&
		m.Generation > 0 && !m.Deleting
}

func (s CNPGMaterialSecret) matches(namespace, name, typ, kind string, controller CNPGMaterialItem) bool {
	return s.Namespace == namespace && s.Type == typ && s.Revision.Item.Name == name &&
		validMaterialRV(s.Revision.ResourceVersion) && s.Controller == controller &&
		s.ControllerAPIVersion == cnpgGroup+"/"+cnpgVersion && s.ControllerKind == kind && !s.Deleting
}

func (s CNPGMaterialSecret) matchesNativeSecret(namespace string, item CNPGMaterialItem, typ string) bool {
	return s.Namespace == namespace && s.Type == typ && s.Revision.Item == item &&
		validMaterialRV(s.Revision.ResourceVersion) && !s.Deleting
}

func distinctMaterialUIDs(uids ...string) bool {
	seen := make(map[string]struct{}, len(uids))
	for _, uid := range uids {
		if _, exists := seen[uid]; exists || !jwsv1.ValidJTI(uid) {
			return false
		}
		seen[uid] = struct{}{}
	}
	return true
}

func validMaterialRV(s string) bool {
	return s != "0" && len(s) <= 128 && principal.MatchString(s)
}

func freshMaterialRead(value, started, completed time.Time) bool {
	return !value.Before(started) && !value.After(completed)
}

func validCNPGPassword(password []byte) bool {
	if len(password) == 0 || len(password) > 4096 {
		return false
	}
	for _, char := range password {
		if char < '!' || char > '~' {
			return false
		}
	}
	return true
}

func publicCNPGCA(raw []byte, now time.Time) (string, *x509.Certificate, bool) {
	if len(raw) == 0 || len(raw) > 64<<10 {
		return "", nil, false
	}
	raw = bytes.TrimSpace(raw)
	if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----\n")) || bytes.Count(raw, []byte("-----BEGIN")) != 1 {
		return "", nil, false
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", nil, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) ||
		!bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil {
		return "", nil, false
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), cert, true
}

func cnpgCertificateDigest(cert *x509.Certificate) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(cert.Raw))
}

func cnpgPublicServerCertificate(raw []byte, host string, roots *x509.CertPool, now time.Time) (string, time.Time, bool) {
	if len(raw) == 0 || len(raw) > 64<<10 {
		return "", time.Time{}, false
	}
	blocks := bytes.Count(raw, []byte("-----BEGIN"))
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for raw = bytes.TrimSpace(raw); len(raw) != 0; raw = bytes.TrimSpace(raw) {
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----\n")) {
			return "", time.Time{}, false
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return "", time.Time{}, false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", time.Time{}, false
		}
		if leaf == nil {
			leaf = cert
		} else {
			intermediates.AddCert(cert)
		}
		blocks--
		raw = rest
	}
	if blocks != 0 || leaf == nil || leaf.IsCA || !slices.Contains(leaf.DNSNames, host) {
		return "", time.Time{}, false
	}
	chains, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates, CurrentTime: now})
	if err != nil {
		return "", time.Time{}, false
	}
	return cnpgCertificateDigest(leaf), earliestCNPGCertificateExpiry(chains, leaf.NotAfter), true
}

func earliestCNPGCertificateExpiry(chains [][]*x509.Certificate, expiry time.Time) time.Time {
	for _, chain := range chains {
		for _, cert := range chain {
			if cert.NotAfter.Before(expiry) {
				expiry = cert.NotAfter
			}
		}
	}
	return expiry
}
