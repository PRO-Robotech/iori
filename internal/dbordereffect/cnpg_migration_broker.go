// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const cnpgMigrationLeaseDomain = "iori/database/cnpg/migration-lease/v1"

type CNPGMigrationPod struct {
	Name, UID string
}

// CNPGMigrationJobWitness joins the current Job ledger and admitted Pod reads.
// The reader confirms the active Job UID with WAL and the Pod with its native
// admission identity, including the sealed image and workload template.
type CNPGMigrationJobWitness struct {
	Run                                 jobledger.ActiveRunQuery
	Pod                                 CNPGMigrationPod
	ServiceAccountUID, PodAuditID       string
	ImageDigest, AdmittedTemplateDigest string
	ValidUntil                          time.Time
}

type ReadCNPGMigrationJobWitness func(context.Context, jobledger.Key, CNPGMigrationPod) (CNPGMigrationJobWitness, error)

type CNPGMigrationBroker struct {
	verifier *CNPGMigrationVerifier
	readJob  ReadCNPGMigrationJobWitness
	readTLS  ReadCNPGMigrationMachineTLS
	connect  connectCNPGMigrationPostgres
}

// NewCNPGMigrationBroker installs the independent authorities for the
// database, human approval, and the exact running Pod.
func NewCNPGMigrationBroker(verifier *CNPGMigrationVerifier, readJob ReadCNPGMigrationJobWitness, readTLS ReadCNPGMigrationMachineTLS) (*CNPGMigrationBroker, error) {
	if readTLS == nil {
		return nil, dborderowner.ErrInvalid
	}
	broker, err := NewCNPGMigrationAuthorizer(verifier, readJob)
	if err != nil {
		return nil, err
	}
	broker.readTLS, broker.connect = readTLS, pgx.ConnectConfig
	return broker, nil
}

// NewCNPGMigrationAuthorizer enables the pure lease reservation path in the
// delivery process. SQL needs the machine-material constructor.
func NewCNPGMigrationAuthorizer(verifier *CNPGMigrationVerifier, readJob ReadCNPGMigrationJobWitness) (*CNPGMigrationBroker, error) {
	if verifier == nil || verifier.readState == nil || readJob == nil {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGMigrationBroker{verifier: verifier, readJob: readJob}, nil
}

type CNPGMigrationCredential struct {
	Lease    CNPGMigrationLeaseKey
	Identity CNPGMigrationSQLIdentity
	DSN      string `json:"-"`
	CA       []byte
}

func (CNPGMigrationCredential) String() string   { return "[CNPG migration credential redacted]" }
func (CNPGMigrationCredential) GoString() string { return "[CNPG migration credential redacted]" }

func (b *CNPGMigrationBroker) authorize(ctx context.Context, approval CNPGMigrationApproval, signature []byte, pod CNPGMigrationPod) (CNPGMigrationPlan, CNPGMigrationLeaseKey, error) {
	var noPlan CNPGMigrationPlan
	var noLease CNPGMigrationLeaseKey
	if b == nil || b.verifier == nil || !objectName(pod.Name) || !jwsv1.ValidJTI(pod.UID) {
		return noPlan, noLease, dborderowner.ErrDenied
	}
	plan, err := b.verifier.Verify(ctx, approval, signature)
	if err != nil {
		return noPlan, noLease, err
	}
	job := approval.Target.Job
	witness, err := b.readJob(ctx, job.Key, pod)
	if err != nil || ctx.Err() != nil {
		return noPlan, noLease, migrationBrokerError(err)
	}
	run := witness.Run
	if witness.Pod != pod || run.Key != job.Key || run.Gate != job.Gate || run.DefinitionDigest != job.DefinitionDigest ||
		witness.ImageDigest != job.ImageDigest || run.Slot.ClusterID != approval.Target.Database.Namespace.ClusterID ||
		run.Slot.Namespace != job.Key.Address.AccountID || run.Slot.Name != jobledger.JobName(job.Key) ||
		!distinctMaterialUIDs(run.Slot.NamespaceUID, run.JobUID, pod.UID, witness.ServiceAccountUID, witness.PodAuditID) ||
		!workloaddelivery.ValidMaterialDigest(run.ChangeDigest) || !workloaddelivery.ValidMaterialDigest(witness.AdmittedTemplateDigest) ||
		!time.Now().Before(witness.ValidUntil) || !time.Now().Before(approval.ExpiresAt) {
		return noPlan, noLease, dborderowner.ErrDenied
	}
	// Pin immutable admission observations as well as the approved logical run.
	// A retry accepts renewal of the observation but never a different audit,
	// service-account UID or admitted template for this Pod.
	digest, err := migrationJobWitnessDigest(plan.Digest(), witness)
	if err != nil {
		return noPlan, noLease, dborderowner.ErrUnavailable
	}
	return plan, CNPGMigrationLeaseKey{Database: approval.Target.Database, DecisionID: approval.DecisionID,
		ApprovalDigest: plan.Digest(), LeaseDigest: digest, JobUID: run.JobUID, PodUID: pod.UID, Login: plan.Login()}, nil
}

// MatchesJobWitness checks that the admitted Job and Pod carry the immutable
// witness recorded at reservation. The calling authority still checks the
// current Job, WAL receipt and lease state before accepting the witness.
func (q CNPGMigrationLeaseRequest) MatchesJobWitness(witness CNPGMigrationJobWitness) bool {
	if !q.Valid() || witness.Run.Key != q.Job || witness.Run.JobUID != q.Key.JobUID || witness.Pod.UID != q.Key.PodUID {
		return false
	}
	digest, err := migrationJobWitnessDigest(q.Key.ApprovalDigest, witness)
	return err == nil && q.Key.LeaseDigest == digest
}

func migrationJobWitnessDigest(approval string, witness CNPGMigrationJobWitness) (string, error) {
	material, err := json.Marshal(struct {
		ApprovalDigest             string
		Run                        jobledger.ActiveRunQuery
		Pod                        CNPGMigrationPod
		ServiceAccountUID, AuditID string
		AdmittedTemplateDigest     string
	}{approval, witness.Run, witness.Pod, witness.ServiceAccountUID, witness.PodAuditID, witness.AdmittedTemplateDigest})
	if err != nil {
		return "", err
	}
	return domainDigest(cnpgMigrationLeaseDomain, material), nil
}

// Prepare reauthorizes the exact Pod and constructs the lease key before any
// SQL role effect. An independent secret store can stage a random 32-byte
// password encoded with raw URL-safe base64 and recover it on an exact retry.
func (b *CNPGMigrationBroker) Prepare(ctx context.Context, approval CNPGMigrationApproval, signature []byte, pod CNPGMigrationPod) (CNPGMigrationLeaseKey, error) {
	_, key, err := b.authorize(ctx, approval, signature, pod)
	return key, err
}

// Issue consumes the staged credential for the exact authorized Pod. The SQL
// role and single-use lease are committed together. Release the credential
// only after the fresh SQL and Job readbacks agree with the reserved attempt.
func (b *CNPGMigrationBroker) Issue(ctx context.Context, key CNPGMigrationLeaseKey, approval CNPGMigrationApproval,
	signature []byte, pod CNPGMigrationPod, password []byte,
) (CNPGMigrationCredential, error) {
	return b.issue(ctx, key, approval, signature, pod, password, nil)
}

func (b *CNPGMigrationBroker) issue(ctx context.Context, key CNPGMigrationLeaseKey, approval CNPGMigrationApproval,
	signature []byte, pod CNPGMigrationPod, password []byte, beforeDispatch func(context.Context) error,
) (CNPGMigrationCredential, error) {
	var empty CNPGMigrationCredential
	if b == nil || b.readTLS == nil || !validMigrationPassword(password) {
		return empty, dborderowner.ErrDenied
	}
	plan, expected, err := b.authorize(ctx, approval, signature, pod)
	if err != nil {
		return empty, err
	}
	if key != expected {
		return empty, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, approval.ExpiresAt)
	defer cancel()
	conn, config, ca, err := b.open(ctx, key.Database, plan.serverLeaf)
	if err != nil {
		return empty, err
	}
	defer closeCNPGMigrationBroker(ctx, conn)
	confirm := func() error {
		current, stillExpected, err := b.authorize(ctx, approval, signature, pod)
		if err != nil {
			return err
		}
		if current != plan || stillExpected != key {
			return dborderowner.ErrDenied
		}
		return nil
	}
	if err := confirm(); err != nil {
		return empty, err
	}
	if beforeDispatch != nil {
		if err := beforeDispatch(ctx); err != nil {
			return empty, err
		}
	}
	var oid uint32
	err = conn.QueryRow(ctx, "SELECT iori_migration.issue($1::text::uuid,$2,$3,$4::text::uuid,$5::text::uuid,$6,$7)",
		key.DecisionID, key.Login, key.LeaseDigest, key.JobUID, key.PodUID, approval.ExpiresAt, string(password)).Scan(&oid)
	if err != nil || oid == 0 {
		return empty, migrationBrokerError(err)
	}
	dsn := migrationDatabaseURL(key.Login, password, config.Host)
	identity, err := plan.verifySQL(ctx, CNPGMigrationSQLProbe{DSN: dsn, TLS: config.TLSConfig}, b.connect)
	if err != nil || identity.LoginOID != oid {
		return empty, migrationBrokerError(err)
	}
	if err := confirm(); err != nil {
		return empty, err
	}
	return CNPGMigrationCredential{Lease: key, Identity: identity, DSN: dsn, CA: ca}, nil
}

func migrationDatabaseURL(login string, password []byte, host string) string {
	endpoint := url.URL{Scheme: "postgresql", User: url.UserPassword(login, string(password)),
		Host: net.JoinHostPort(host, "5432"), Path: "/" + cnpgApplicationDB, RawQuery: "connect_timeout=5&sslmode=verify-full"}
	return endpoint.String()
}

// Retire first commits NOLOGIN and membership revocation. A separate SQL
// transaction drains the login's sessions and retains the consumed decision.
func (b *CNPGMigrationBroker) Retire(ctx context.Context, key CNPGMigrationLeaseKey) (bool, error) {
	if b == nil || b.readTLS == nil || ctx == nil || ctx.Err() != nil || !distinctMaterialUIDs(key.DecisionID, key.JobUID, key.PodUID) ||
		!key.Database.valid() || !workloaddelivery.ValidMaterialDigest(key.LeaseDigest) || !strings.HasPrefix(key.Login, cnpgMigrationLoginPrefix) ||
		len(key.Login) != len(cnpgMigrationLoginPrefix)+32 || !cnpgSQLName.MatchString(key.Login) {
		return false, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	conn, _, _, err := b.open(ctx, key.Database, "")
	if err != nil {
		return false, err
	}
	defer closeCNPGMigrationBroker(ctx, conn)
	args := []any{key.DecisionID, key.Login, key.LeaseDigest, key.JobUID, key.PodUID}
	var oid uint32
	if err := conn.QueryRow(ctx, "SELECT iori_migration.disable($1::text::uuid,$2,$3,$4::text::uuid,$5::text::uuid)", args...).Scan(&oid); err != nil {
		return false, migrationBrokerError(err)
	}
	if oid == 0 {
		// The SQL transaction retained a tombstone before any login was issued.
		return true, nil
	}
	var drained bool
	if err := conn.QueryRow(ctx, "SELECT iori_migration.drain($1::text::uuid,$2,$3,$4::text::uuid,$5::text::uuid)", args...).Scan(&drained); err != nil {
		return false, migrationBrokerError(err)
	}
	return drained, nil
}

func validMigrationPassword(password []byte) bool {
	if len(password) != base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	var decoded [33]byte
	defer clear(decoded[:])
	n, err := base64.RawURLEncoding.Strict().Decode(decoded[:], password)
	return err == nil && n == 32
}

func migrationBrokerError(err error) error {
	var pgErr *pgconn.PgError
	if errors.Is(err, dborderowner.ErrDenied) || errors.Is(err, dborderowner.ErrNotFound) ||
		errors.Is(err, jobledger.ErrDenied) || errors.Is(err, jobledger.ErrStale) ||
		(errors.As(err, &pgErr) && pgErr.Code == "42501") {
		return dborderowner.ErrDenied
	}
	return dborderowner.ErrUnavailable
}

func closeCNPGMigrationBroker(ctx context.Context, conn *pgx.Conn) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	_ = conn.Close(cleanup)
}
