// Package store persists Iori's declarations and operation receipts.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	ReplaceSpecRPC       = "kacho.cloud.iori.v1.EnvironmentService.ReplaceSpec"
	PublicAudience       = "public"
	PrivateAudience      = "private"
	ResultSaved          = "saved"
	ResultAlreadyCurrent = "already_current"
)

var (
	ErrNotFound         = errors.New("environment not found")
	ErrProfileChanged   = errors.New("environment platform profile changed")
	ErrRevisionConflict = errors.New("environment revision changed")
	ErrWALUnavailable   = errors.New("WAL confirmation unavailable")
)

type Address struct {
	AccountID, ProjectID, ApplicationID, EnvironmentID string
}

func (a Address) args() []any {
	return []any{a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID}
}

// TrustedBuildPolicy is the exact installed image policy epoch. Its zero value
// identifies an Environment using the base OCI profile.
type TrustedBuildPolicy struct {
	ID, Revision string
}

type Environment struct {
	Address                  Address
	Name                     string
	CreatedAt                time.Time
	Confirmed                bool
	Platforms                []string
	Creator                  *Creator
	TrustedBuild             TrustedBuildPolicy
	TrustedBuildGeneration   int64
	TrustedBuildPolicyDigest string
	NativeSourceVersion      time.Time
}

type Application struct {
	Address   Address
	Name      string
	CreatedAt time.Time
	Confirmed bool
	Creator   *Creator
}

type Creator struct {
	SubjectID, SubjectKind, ClientID string
}

type Snapshot struct {
	Revision, NormalizationVersion int64
	CreatedAt                      time.Time
	Digest                         string
	Spec                           json.RawMessage
	ComponentFingerprints          map[string]string
}

type Receipt struct {
	ID, Key, SubjectID, SubjectKind, ClientID, RPC, Result string
	OwnerAccountID, RecoveryProfile                        string
	Address                                                Address
	RequestHash                                            []byte
	RuleVersion, Revision                                  int64
	AssignmentGeneration                                   int64
	StatusSequence                                         int64
	CommittedAt                                            time.Time
}

// ReceiptScope is the metadata used to authorize retrieval of an operation.
type ReceiptScope struct {
	ID, SubjectID, SubjectKind, ClientID, RPC, Audience string
	OwnerAccountID                                      string
	Address                                             Address
	VaultItemID, VaultKind                              string
}

type Store struct {
	pool         *pgxpool.Pool
	heavy        *pgxpool.Pool
	reports      *pgxpool.Pool
	authority    WALAuthority
	catalogSlots chan struct{}
}

func New(pool *pgxpool.Pool, authority WALAuthority) (*Store, error) {
	if pool == nil || authority == nil {
		return nil, errors.New("store requires a PostgreSQL pool and WAL authority")
	}
	return &Store{pool: pool, heavy: pool, reports: pool, authority: authority,
		catalogSlots: make(chan struct{}, min(pool.Stat().MaxConns(), maxConcurrentCatalogSnapshots))}, nil
}

// CheckRuntime verifies that the connection login can use only the runtime path.
func (s *Store) CheckRuntime(ctx context.Context) error {
	return checkRuntime(ctx, s.pool)
}

func checkRuntime(ctx context.Context, db dbQueryRower) error {
	const query = `SELECT current_user = session_user
		AND r.rolcanlogin
		AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
		AND pg_catalog.pg_has_role(session_user, 'iori_runtime', 'USAGE')
		AND NOT EXISTS (
		    SELECT 1 FROM pg_catalog.pg_roles AS extra
		    WHERE (extra.rolname IN ('iori_owner', 'iori_resolver', 'pg_database_owner', 'pg_read_all_data',
		         'pg_write_all_data', 'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program')
		         AND pg_catalog.pg_has_role(session_user, extra.oid, 'MEMBER'))
		       OR ((extra.rolsuper OR extra.rolbypassrls OR extra.rolcreaterole OR extra.rolcreatedb OR extra.rolreplication)
		         AND pg_catalog.pg_has_role(session_user, extra.oid, 'SET')))
		FROM pg_catalog.pg_roles AS r WHERE r.rolname = session_user`
	var allowed bool
	if err := db.QueryRow(ctx, query).Scan(&allowed); err != nil {
		return fmt.Errorf("check PostgreSQL runtime role: %w", err)
	}
	if !allowed {
		return errors.New("PostgreSQL runtime requires a restricted Iori login")
	}
	return nil
}

// GetApplication resolves metadata for authorization of the exact application address.
func (s *Store) GetApplication(ctx context.Context, applicationID string) (Application, error) {
	const query = `SELECT account_id, project_id, application_id, name, created_at, confirmed,
		creator_id, creator_kind, creator_client_id FROM iori.locate_application($1)`
	var app Application
	var creator creatorColumns
	err := s.requestPool(ctx).QueryRow(ctx, query, applicationID).Scan(&app.Address.AccountID, &app.Address.ProjectID,
		&app.Address.ApplicationID, &app.Name, &app.CreatedAt, &app.Confirmed,
		&creator.id, &creator.kind, &creator.clientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Application{}, ErrNotFound
	}
	if err != nil {
		return Application{}, fmt.Errorf("locate application: %w", err)
	}
	app.CreatedAt = app.CreatedAt.UTC()
	app.Creator = creator.value()
	return app, nil
}

// GetEnvironment resolves metadata for authorization. Use ReadEnvironment for a response.
func (s *Store) GetEnvironment(ctx context.Context, environmentID string) (Environment, error) {
	const query = `SELECT e.account_id, e.project_id, e.application_id, e.environment_id,
		e.name, e.created_at, e.confirmed, e.required_platforms, e.creator_id, e.creator_kind, e.creator_client_id,
		trusted_build_policy_id, trusted_build_policy_revision, trusted_build_generation, trusted_build_policy_digest,
		(pg_catalog.to_jsonb(e)->>'native_source_version')::timestamptz
		FROM iori.locate_environment($1) AS e CROSS JOIN iori.locate_environment_trusted_build_epoch($1)`
	env, err := scanEnvironment(s.requestPool(ctx).QueryRow(ctx, query, environmentID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Environment{}, ErrNotFound
	}
	if err != nil {
		return Environment{}, fmt.Errorf("locate environment: %w", err)
	}
	return env, nil
}

// ReadEnvironmentMetadata reads only the metadata of a confirmed Environment
// under the same scope and WAL boundary used by ReadEnvironment.
func (s *Store) ReadEnvironmentMetadata(ctx context.Context, address Address) (Environment, error) {
	const query = `SELECT e.name, e.created_at
		FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
		WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) = ($1, $2, $3, $4)
		AND e.confirmed AND a.confirmed`
	var env Environment
	err := s.scopedWithWAL(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		err := tx.QueryRow(ctx, query, address.args()...).Scan(&env.Name, &env.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrNotFound
		}
		return err == nil, err
	}, walConfirmation{flushLocal: true, openBeforeAcquire: true})
	if err != nil {
		return Environment{}, err
	}
	env.Address = address
	env.Confirmed = true
	env.CreatedAt = env.CreatedAt.UTC()
	return env, nil
}

// ReadEnvironment reads metadata and the revision pointer in a single database snapshot.
// The external primary approval is obtained before acquiring the serving transaction.
func (s *Store) ReadEnvironment(ctx context.Context, address Address) (Environment, *Snapshot, error) {
	var env Environment
	var snapshot *Snapshot
	err := s.scopedWithWAL(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		const query = `SELECT e.account_id, e.project_id, e.application_id, e.environment_id,
			e.name, e.created_at, e.confirmed AND a.confirmed, e.required_platforms,
			e.creator_id, e.creator_kind, e.creator_client_id,
				e.trusted_build_policy_id, e.trusted_build_policy_revision, e.trusted_build_generation, e.trusted_build_policy_digest,
				` + environmentConfirmationVersion + `
			FROM iori.environments AS e JOIN iori.applications AS a USING (account_id, project_id, application_id)
			WHERE (e.account_id, e.project_id, e.application_id, e.environment_id) = ($1, $2, $3, $4)`
		var err error
		env, err = scanEnvironment(tx.QueryRow(ctx, query, address.args()...))
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrNotFound
		}
		if err != nil || !env.Confirmed {
			return err == nil, err
		}
		snapshot, err = readCurrent(ctx, tx, address)
		return true, err
	}, walConfirmation{flushLocal: true, openBeforeAcquire: true})
	if err != nil {
		return Environment{}, nil, err
	}
	return env, snapshot, nil
}

func (s *Store) GetCurrent(ctx context.Context, address Address) (*Snapshot, error) {
	_, current, err := s.ReadEnvironment(ctx, address)
	return current, err
}

func scanEnvironment(row pgx.Row) (Environment, error) {
	var env Environment
	var creator creatorColumns
	var version *time.Time
	err := row.Scan(&env.Address.AccountID, &env.Address.ProjectID, &env.Address.ApplicationID,
		&env.Address.EnvironmentID, &env.Name, &env.CreatedAt, &env.Confirmed, &env.Platforms,
		&creator.id, &creator.kind, &creator.clientID, &env.TrustedBuild.ID, &env.TrustedBuild.Revision, &env.TrustedBuildGeneration, &env.TrustedBuildPolicyDigest, &version)
	env.CreatedAt = env.CreatedAt.UTC()
	env.Creator = creator.value()
	env.NativeSourceVersion = versionOrZero(version)
	return env, err
}

type creatorColumns struct {
	id, kind, clientID *string
}

func (c creatorColumns) value() *Creator {
	if c.id == nil || c.kind == nil || c.clientID == nil {
		return nil
	}
	return &Creator{SubjectID: *c.id, SubjectKind: *c.kind, ClientID: *c.clientID}
}

func readCurrent(ctx context.Context, tx pgx.Tx, address Address) (*Snapshot, error) {
	const query = `SELECT r.revision, r.normalization_version, r.created_at, r.digest, r.spec, r.component_fingerprints
		FROM iori.spec_heads AS h JOIN iori.spec_revisions AS r
		USING (account_id, project_id, application_id, environment_id, revision)
		WHERE (h.account_id, h.project_id, h.application_id, h.environment_id) = ($1, $2, $3, $4)`
	var current Snapshot
	err := tx.QueryRow(ctx, query, address.args()...).Scan(&current.Revision, &current.NormalizationVersion,
		&current.CreatedAt, &current.Digest, &current.Spec, &current.ComponentFingerprints)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read current declaration: %w", err)
	}
	current.CreatedAt = current.CreatedAt.UTC()
	return &current, nil
}

const receiptColumns = `operation_id, idempotency_key, subject_id, subject_kind, client_id, rpc, result,
	account_id, project_id, application_id, environment_id, request_hash, rule_version, COALESCE(revision, 0), committed_at,
	owner_account_id`

func (s *Store) FindReceipt(ctx context.Context, address Address, subject, key, ownerAccountID string) (*Receipt, error) {
	ownerAccountID = receiptOwnerAccount(address, ownerAccountID)
	var receipt *Receipt
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		receipt, err = findReceipt(ctx, tx, address, subject, key, ownerAccountID, ReplaceSpecRPC)
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func findReceipt(ctx context.Context, tx pgx.Tx, address Address, subject, key, ownerAccountID, rpc string) (*Receipt, error) {
	query := `SELECT ` + receiptProjection(rpc) + ` FROM iori.operation_receipts
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
		AND subject_id = $5 AND idempotency_key = $6 AND rpc = $7`
	receipt, err := scanReceiptForRPC(tx.QueryRow(ctx, query, append(address.args(), subject, key, rpc)...), rpc)
	if err == nil && receipt != nil && receipt.OwnerAccountID != ownerAccountID {
		return nil, ErrNotFound
	}
	return receipt, err
}

func (s *Store) LocateReceipt(ctx context.Context, operationID string) (*ReceiptScope, error) {
	const query = `SELECT operation_id, subject_id, subject_kind, client_id, rpc, audience,
		account_id, project_id, application_id, environment_id, owner_account_id FROM iori.locate_receipt($1)`
	var scope ReceiptScope
	err := s.requestPool(ctx).QueryRow(ctx, query, operationID).Scan(&scope.ID, &scope.SubjectID, &scope.SubjectKind,
		&scope.ClientID, &scope.RPC, &scope.Audience, &scope.Address.AccountID, &scope.Address.ProjectID,
		&scope.Address.ApplicationID, &scope.Address.EnvironmentID, &scope.OwnerAccountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return s.locateVaultReceipt(ctx, operationID)
	}
	if err != nil {
		return nil, fmt.Errorf("locate operation: %w", err)
	}
	return &scope, nil
}

func (s *Store) GetReceipt(ctx context.Context, operationID string) (*Receipt, error) {
	scope, err := s.LocateReceipt(ctx, operationID)
	if scope == nil || err != nil || scope.Audience != PublicAudience {
		return nil, err
	}
	var receipt *Receipt
	err = s.protected(ctx, scope.Address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		query := `SELECT ` + receiptProjection(scope.RPC) + ` FROM iori.operation_receipts
			WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
			AND operation_id = $5 AND rpc = $6`
		var err error
		receipt, err = scanReceiptForRPC(tx.QueryRow(ctx, query, append(scope.Address.args(), operationID, scope.RPC)...), scope.RPC)
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func receiptProjection(rpc string) string {
	switch rpc {
	case CreateApplicationRPC, CreateEnvironmentRPC:
		return receiptColumns + `, COALESCE(recovery_profile, '')`
	case AssignControllerRPC:
		return receiptColumns + `, assignment_generation`
	case ReportAssignmentBarrierRPC:
		return receiptColumns + `, barrier_generation`
	case ReportStatusRPC:
		return receiptColumns + `, status_generation, status_sequence`
	}
	return receiptColumns
}

func scanReceipt(row pgx.Row) (*Receipt, error) {
	return scanReceiptForRPC(row, "")
}

func scanReceiptForRPC(row pgx.Row, rpc string) (*Receipt, error) {
	var receipt Receipt
	fields := []any{&receipt.ID, &receipt.Key, &receipt.SubjectID, &receipt.SubjectKind, &receipt.ClientID,
		&receipt.RPC, &receipt.Result, &receipt.Address.AccountID, &receipt.Address.ProjectID, &receipt.Address.ApplicationID,
		&receipt.Address.EnvironmentID, &receipt.RequestHash, &receipt.RuleVersion, &receipt.Revision, &receipt.CommittedAt,
		&receipt.OwnerAccountID}
	switch rpc {
	case CreateApplicationRPC, CreateEnvironmentRPC:
		fields = append(fields, &receipt.RecoveryProfile)
	case AssignControllerRPC, ReportAssignmentBarrierRPC:
		fields = append(fields, &receipt.AssignmentGeneration)
	case ReportStatusRPC:
		fields = append(fields, &receipt.AssignmentGeneration, &receipt.StatusSequence)
	}
	err := row.Scan(fields...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read operation receipt: %w", err)
	}
	receipt.CommittedAt = receipt.CommittedAt.UTC()
	return &receipt, nil
}

func receiptOwnerAccount(address Address, ownerAccountID string) string {
	if ownerAccountID == "" {
		return address.AccountID
	}
	return ownerAccountID
}

func databaseCommitTime(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	var committedAt time.Time
	if err := tx.QueryRow(ctx, `SELECT date_trunc('second', clock_timestamp())`).Scan(&committedAt); err != nil {
		return time.Time{}, fmt.Errorf("read database time: %w", err)
	}
	return committedAt.UTC(), nil
}

func writeReceipt(ctx context.Context, tx pgx.Tx, receipt Receipt, requestID string, proof *ProofBinding) error {
	columns := `account_id, project_id, application_id, environment_id, operation_id, idempotency_key,
		subject_id, subject_kind, client_id, rpc, audience, request_hash, rule_version, committed_at, result, revision,
		owner_account_id, proof_issuer, proof_type, proof_jti, proof_digest`
	values := `$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NULLIF($16::bigint, 0), $17,
		$18, $19, $20, $21`
	args := append(receipt.Address.args(), receipt.ID, receipt.Key,
		receipt.SubjectID, receipt.SubjectKind, receipt.ClientID, receipt.RPC, PublicAudience,
		receipt.RequestHash, receipt.RuleVersion, receipt.CommittedAt, receipt.Result, receipt.Revision, receipt.OwnerAccountID)
	if proof == nil {
		args = append(args, nil, nil, nil, nil)
	} else {
		args = append(args, proof.Issuer, proof.Type, proof.JTI, proof.PayloadDigest[:])
	}
	if receipt.RPC == AssignControllerRPC {
		columns += ", assignment_generation"
		values += ", $22"
		args = append(args, receipt.AssignmentGeneration)
	}
	if receipt.RecoveryProfile != "" {
		columns += ", recovery_profile"
		values += ", $22"
		args = append(args, receipt.RecoveryProfile)
	}
	insertReceipt := `INSERT INTO iori.operation_receipts (` + columns + `) VALUES (` + values + `)`
	_, err := tx.Exec(ctx, insertReceipt, args...)
	if err != nil {
		return fmt.Errorf("write operation receipt: %w", err)
	}

	const insertAudit = `INSERT INTO iori.audit_events
		(account_id, project_id, application_id, environment_id, operation_id, request_id)
		VALUES ($1, $2, $3, $4, $5, $6)`
	if _, err := tx.Exec(ctx, insertAudit, append(receipt.Address.args(), receipt.ID, requestID)...); err != nil {
		return fmt.Errorf("write operation audit: %w", err)
	}
	return nil
}
