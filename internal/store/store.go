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

type Environment struct {
	Address   Address
	Name      string
	CreatedAt time.Time
	Confirmed bool
	Platforms []string
}

type Snapshot struct {
	Revision, NormalizationVersion int64
	CreatedAt                      time.Time
	Digest                         string
	Spec                           json.RawMessage
	ComponentFingerprints          map[string]string
}

type Receipt struct {
	ID, Key, SubjectID, SubjectKind, ClientID, Result string
	Address                                           Address
	RequestHash                                       []byte
	RuleVersion, Revision                             int64
	CommittedAt                                       time.Time
}

// ReceiptScope is the metadata used to authorize retrieval of an operation.
type ReceiptScope struct {
	ID, SubjectID, SubjectKind, ClientID, RPC, Audience string
	Address                                             Address
}

type Store struct {
	pool      *pgxpool.Pool
	authority WALAuthority
}

func New(pool *pgxpool.Pool, authority WALAuthority) (*Store, error) {
	if pool == nil || authority == nil {
		return nil, errors.New("store requires a PostgreSQL pool and WAL authority")
	}
	return &Store{pool: pool, authority: authority}, nil
}

// CheckRuntime verifies that the connection login can use only the runtime path.
func (s *Store) CheckRuntime(ctx context.Context) error {
	const query = `SELECT current_user = session_user
		AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
		AND pg_has_role(session_user, 'iori_runtime', 'USAGE')
		AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles AS extra
		    WHERE extra.rolname IN ('iori_owner', 'iori_resolver', 'pg_read_all_data', 'pg_write_all_data',
		        'pg_read_server_files', 'pg_write_server_files', 'pg_execute_server_program')
		    AND pg_has_role(session_user, extra.oid, 'MEMBER'))
		FROM pg_catalog.pg_roles AS r WHERE r.rolname = session_user`
	var allowed bool
	if err := s.pool.QueryRow(ctx, query).Scan(&allowed); err != nil {
		return fmt.Errorf("check PostgreSQL runtime role: %w", err)
	}
	if !allowed {
		return errors.New("PostgreSQL runtime requires a restricted Iori login")
	}
	return nil
}

// GetEnvironment resolves metadata for authorization. Use ReadEnvironment for a response.
func (s *Store) GetEnvironment(ctx context.Context, environmentID string) (Environment, error) {
	const query = `SELECT account_id, project_id, application_id, environment_id,
		name, created_at, confirmed, required_platforms FROM iori.locate_environment($1)`
	env, err := scanEnvironment(s.pool.QueryRow(ctx, query, environmentID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Environment{}, ErrNotFound
	}
	if err != nil {
		return Environment{}, fmt.Errorf("locate environment: %w", err)
	}
	return env, nil
}

// ReadEnvironment reads metadata and the revision pointer in a single database snapshot.
func (s *Store) ReadEnvironment(ctx context.Context, address Address) (Environment, *Snapshot, error) {
	var env Environment
	var snapshot *Snapshot
	err := s.protected(ctx, address, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		const query = `SELECT e.account_id, e.project_id, e.application_id, e.environment_id,
			e.name, e.created_at, e.confirmed AND a.confirmed, e.required_platforms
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
	})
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
	err := row.Scan(&env.Address.AccountID, &env.Address.ProjectID, &env.Address.ApplicationID,
		&env.Address.EnvironmentID, &env.Name, &env.CreatedAt, &env.Confirmed, &env.Platforms)
	env.CreatedAt = env.CreatedAt.UTC()
	return env, err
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

const receiptColumns = `operation_id, idempotency_key, subject_id, subject_kind, client_id, result,
	account_id, project_id, application_id, environment_id, request_hash, rule_version, revision, committed_at`

func (s *Store) FindReceipt(ctx context.Context, address Address, subject, key string) (*Receipt, error) {
	var receipt *Receipt
	err := s.protected(ctx, address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		receipt, err = findReceipt(ctx, tx, address, subject, key)
		return receipt != nil, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func findReceipt(ctx context.Context, tx pgx.Tx, address Address, subject, key string) (*Receipt, error) {
	const query = `SELECT ` + receiptColumns + ` FROM iori.operation_receipts
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
		AND subject_id = $5 AND idempotency_key = $6 AND rpc = $7`
	return scanReceipt(tx.QueryRow(ctx, query, append(address.args(), subject, key, ReplaceSpecRPC)...))
}

func (s *Store) LocateReceipt(ctx context.Context, operationID string) (*ReceiptScope, error) {
	const query = `SELECT operation_id, subject_id, subject_kind, client_id, rpc, audience,
		account_id, project_id, application_id, environment_id FROM iori.locate_receipt($1)`
	var scope ReceiptScope
	err := s.pool.QueryRow(ctx, query, operationID).Scan(&scope.ID, &scope.SubjectID, &scope.SubjectKind,
		&scope.ClientID, &scope.RPC, &scope.Audience, &scope.Address.AccountID, &scope.Address.ProjectID,
		&scope.Address.ApplicationID, &scope.Address.EnvironmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("locate operation: %w", err)
	}
	return &scope, nil
}

func (s *Store) GetReceipt(ctx context.Context, operationID string) (*Receipt, error) {
	scope, err := s.LocateReceipt(ctx, operationID)
	if scope == nil || err != nil {
		return nil, err
	}
	var receipt *Receipt
	err = s.protected(ctx, scope.Address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		const query = `SELECT ` + receiptColumns + ` FROM iori.operation_receipts
			WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
			AND operation_id = $5`
		var err error
		receipt, err = scanReceipt(tx.QueryRow(ctx, query, append(scope.Address.args(), operationID)...))
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

func scanReceipt(row pgx.Row) (*Receipt, error) {
	var receipt Receipt
	err := row.Scan(&receipt.ID, &receipt.Key, &receipt.SubjectID, &receipt.SubjectKind, &receipt.ClientID,
		&receipt.Result, &receipt.Address.AccountID, &receipt.Address.ProjectID, &receipt.Address.ApplicationID,
		&receipt.Address.EnvironmentID, &receipt.RequestHash, &receipt.RuleVersion, &receipt.Revision, &receipt.CommittedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read operation receipt: %w", err)
	}
	receipt.CommittedAt = receipt.CommittedAt.UTC()
	return &receipt, nil
}
