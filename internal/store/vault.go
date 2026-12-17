// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/iori/internal/registrationversion"
)

const (
	VaultIntentPending   = "PENDING"
	VaultIntentCommitted = "COMMITTED"
	VaultIntentClosed    = "CLOSED"
)

var (
	ErrVaultIntentPending      = errors.New("Vault item has an active write intent")
	ErrVaultIntentTerminal     = errors.New("Vault write intent is terminal")
	ErrVaultVersionConflict    = errors.New("Vault item version changed")
	ErrVaultItemInUse          = errors.New("Vault item has a holding reference")
	ErrVaultBindingUnavailable = errors.New("Vault binding is unavailable")
)

// VaultBindingUnavailableError identifies the declaration reference rejected at commit.
type VaultBindingUnavailableError struct {
	Kind, ItemID, Version, Key string
}

func (*VaultBindingUnavailableError) Error() string { return ErrVaultBindingUnavailable.Error() }
func (*VaultBindingUnavailableError) Unwrap() error { return ErrVaultBindingUnavailable }

// VaultFingerprint authenticates the canonical original request with an external key.
type VaultFingerprint struct {
	RuleVersion int64
	KeyID       string
	MAC         [32]byte
}

type VaultIntentRequest struct {
	Address                                                   Address
	Kind, Action, ItemID, Name, OperationID, Nonce, RequestID string
	ExpectedVersion                                           int64
	Actor                                                     Creator
	OwnerAccountID, Key                                       string
	Keys                                                      []string
	Fingerprint                                               VaultFingerprint
	// MatchFingerprint recomputes the input under retained rules and key. It does local work only.
	MatchFingerprint func(ruleVersion int64, keyID string) ([32]byte, error)
	// Path derives the canonical physical path from trusted IDs and reserved version. It does local work only.
	Path func(itemID string, version int64, operationID string) (string, error)
}

type VaultIntent struct {
	Address                                                      Address
	Actor                                                        Creator
	OwnerAccountID, ID, Kind, Action, State, ItemID, Nonce, Path string
	Name, SourceVersion, RequestID, AuditID                      string
	Version, ExpectedVersion                                     int64
	Keys                                                         []string
	CreatedAt, CommittedAt                                       time.Time
	Item                                                         *VaultItem
	ReservedNow                                                  bool
}

type VaultItem struct {
	Address                             Address
	ID, Kind, Name, Path, SourceVersion string
	Version                             int64
	Keys                                []string
	Creator                             *Creator
	CreatedAt, UpdatedAt                time.Time
	DeletedAt                           *time.Time
}

const vaultItemScope = `(account_id, project_id, application_id, environment_id, kind, item_id) = ($1, $2, $3, $4, $5, $6)`
const vaultIntentScope = `(w.account_id, w.project_id, w.application_id, w.environment_id) = ($1, $2, $3, $4)`

type savedVaultIntent struct {
	VaultIntent
	fingerprint VaultFingerprint
}

func lockVaultEnvironment(ctx context.Context, tx pgx.Tx, address Address) error {
	var confirmed bool
	err := tx.QueryRow(ctx, `SELECT confirmed FROM iori.lock_environment($1, $2, $3, $4)`, address.args()...).Scan(&confirmed)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !confirmed) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("lock Vault Environment: %w", err)
	}
	return nil
}

func readVaultIntent(ctx context.Context, tx pgx.Tx, address Address, predicate string, args ...any) (*savedVaultIntent, error) {
	const selectIntent = `SELECT w.operation_id, w.kind, w.action, w.state, w.item_id, w.nonce, w.path,
		i.name, ` + vaultRegistrationSource + `, w.version, w.expected_version, w.keys, w.created_at, w.committed_at,
		w.owner_account_id, w.subject_id, w.subject_kind, w.client_id, w.rule_version, w.hmac_key_id,
		w.request_mac, COALESCE(w.request_id, ''), COALESCE(w.audit_id::text, '')
		FROM iori.vault_intents AS w JOIN iori.vault_items AS i
		USING (account_id, project_id, application_id, environment_id, kind, item_id)` + vaultRegistrationJoin + `
		WHERE ` + vaultIntentScope
	var saved savedVaultIntent
	saved.Address = address
	var source time.Time
	var committedAt *time.Time
	var mac []byte
	err := tx.QueryRow(ctx, selectIntent+predicate, append(address.args(), args...)...).Scan(
		&saved.ID, &saved.Kind, &saved.Action, &saved.State, &saved.ItemID, &saved.Nonce, &saved.Path,
		&saved.Name, &source, &saved.Version, &saved.ExpectedVersion, &saved.Keys, &saved.CreatedAt, &committedAt,
		&saved.OwnerAccountID, &saved.Actor.SubjectID, &saved.Actor.SubjectKind, &saved.Actor.ClientID,
		&saved.fingerprint.RuleVersion, &saved.fingerprint.KeyID, &mac, &saved.RequestID, &saved.AuditID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read Vault intent: %w", err)
	}
	saved.SourceVersion = registrationversion.Format(source)
	saved.CreatedAt = saved.CreatedAt.UTC()
	if committedAt != nil {
		saved.CommittedAt = committedAt.UTC()
	}
	copy(saved.fingerprint.MAC[:], mac)
	return &saved, nil
}

func matchVaultFingerprint(input, saved VaultFingerprint, compare func(int64, string) ([32]byte, error)) error {
	mac := input.MAC
	if input.RuleVersion != saved.RuleVersion || input.KeyID != saved.KeyID {
		if compare == nil {
			return ErrIdempotencyConflict
		}
		var err error
		mac, err = compare(saved.RuleVersion, saved.KeyID)
		if err != nil {
			return err
		}
	}
	if !hmac.Equal(mac[:], saved.MAC[:]) {
		return ErrIdempotencyConflict
	}
	return nil
}

// ReserveVaultIntent returns the canonical intent after confirming its WAL boundary.
func (s *Store) ReserveVaultIntent(ctx context.Context, request VaultIntentRequest) (*VaultIntent, error) {
	request.OwnerAccountID = receiptOwnerAccount(request.Address, request.OwnerAccountID)
	var intent *VaultIntent
	err := s.protected(ctx, request.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockVaultEnvironment(ctx, tx, request.Address); err != nil {
			return false, err
		}
		const byKey = ` AND (w.owner_account_id, w.subject_kind, w.subject_id, w.client_id, w.kind, w.action, w.idempotency_key,
			CASE WHEN w.action = 'create' THEN '' ELSE w.item_id END)
			= ($5, $6, $7, $8, $9, $10, $11, CASE WHEN $10 = 'create' THEN '' ELSE $12::text END)`
		saved, err := readVaultIntent(ctx, tx, request.Address, byKey, request.OwnerAccountID, request.Actor.SubjectKind,
			request.Actor.SubjectID, request.Actor.ClientID, request.Kind, request.Action, request.Key, request.ItemID)
		if err != nil {
			return false, err
		}
		if saved == nil {
			intent, err = reserveNewVaultIntent(ctx, tx, request)
			return true, err
		}
		if err := matchVaultFingerprint(request.Fingerprint, saved.fingerprint, request.MatchFingerprint); err != nil {
			return false, err
		}
		intent = &saved.VaultIntent
		if intent.State == VaultIntentCommitted {
			return true, loadVaultReceiptItem(ctx, tx, intent)
		}
		intent.RequestID = request.RequestID
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	if intent.State == VaultIntentClosed {
		return nil, ErrVaultIntentTerminal
	}
	if intent.ReservedNow && intent.State == VaultIntentPending {
		s.wakeVaultIntentProjection(ctx, intent)
	}
	return intent, nil
}

func (s *Store) wakeVaultIntentProjection(ctx context.Context, intent *VaultIntent) {
	if intent.Actor.SubjectKind == "user" && strings.HasPrefix(intent.Actor.SubjectID, "user:") &&
		intent.OwnerAccountID == intent.Address.AccountID {
		s.wakeVaultHumanProjection(ctx)
	}
}

func reserveNewVaultIntent(ctx context.Context, tx pgx.Tx, request VaultIntentRequest) (*VaultIntent, error) {
	if request.Path == nil || request.RequestID == "" {
		return nil, errors.New("Vault reservation requires a path and request ID")
	}
	now, err := databaseCommitTime(ctx, tx)
	if err != nil {
		return nil, err
	}
	var version int64
	switch request.Action {
	case "create":
		version = 1
		const insert = `INSERT INTO iori.vault_items
			(account_id, project_id, application_id, environment_id, kind, item_id, name, source_at,
				creator_id, creator_kind, creator_client_id, last_version)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 1)`
		_, err := tx.Exec(ctx, insert, append(request.Address.args(), request.Kind, request.ItemID, request.Name, now,
			request.Actor.SubjectID, request.Actor.SubjectKind, request.Actor.ClientID)...)
		if err != nil {
			return nil, vaultWriteError("reserve Vault item", err)
		}
	case "update", "delete":
		version, err = reserveVaultItemVersion(ctx, tx, request)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("invalid Vault intent action")
	}

	path, err := request.Path(request.ItemID, version, request.OperationID)
	if err != nil {
		return nil, err
	}
	keys := request.Keys
	if request.Action == "delete" {
		keys = []string{}
	}
	const insert = `INSERT INTO iori.vault_intents
		(account_id, project_id, application_id, environment_id, kind, item_id, action, operation_id,
			expected_version, version, nonce, path, owner_account_id, subject_id, subject_kind, client_id,
			idempotency_key, rule_version, hmac_key_id, request_mac, keys, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)`
	_, err = tx.Exec(ctx, insert, append(request.Address.args(), request.Kind, request.ItemID, request.Action, request.OperationID,
		request.ExpectedVersion, version, request.Nonce, path, request.OwnerAccountID, request.Actor.SubjectID, request.Actor.SubjectKind,
		request.Actor.ClientID, request.Key, request.Fingerprint.RuleVersion, request.Fingerprint.KeyID, request.Fingerprint.MAC[:], keys, now)...)
	if err != nil {
		return nil, vaultWriteError("reserve Vault intent", err)
	}
	saved, err := readVaultIntent(ctx, tx, request.Address, ` AND w.operation_id = $5`, request.OperationID)
	if err != nil {
		return nil, err
	}
	if saved == nil {
		return nil, errors.New("Vault intent missing after reservation")
	}
	saved.RequestID = request.RequestID
	saved.ReservedNow = true
	return &saved.VaultIntent, nil
}

func reserveVaultItemVersion(ctx context.Context, tx pgx.Tx, request VaultIntentRequest) (int64, error) {
	args := append(request.Address.args(), request.Kind, request.ItemID)
	const current = `SELECT current_version, last_version FROM iori.vault_items
		WHERE ` + vaultItemScope + ` AND current_version IS NOT NULL AND deleted_at IS NULL FOR UPDATE`
	var version, allocated int64
	err := tx.QueryRow(ctx, current, args...).Scan(&version, &allocated)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("lock Vault item: %w", err)
	}

	var pending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM iori.vault_intents WHERE `+vaultItemScope+
		` AND state = 'PENDING')`, args...).Scan(&pending); err != nil {
		return 0, fmt.Errorf("read active Vault write slot: %w", err)
	}
	if pending {
		return 0, ErrVaultIntentPending
	}
	if request.ExpectedVersion != version {
		return 0, ErrVaultVersionConflict
	}
	if request.Action == "delete" {
		return version, requireVaultItemUnused(ctx, tx, request.Address, request.Kind, request.ItemID)
	}
	if allocated == math.MaxInt64 {
		return 0, errors.New("Vault item version exhausted")
	}
	const allocate = `UPDATE iori.vault_items SET last_version = last_version + 1 WHERE ` + vaultItemScope +
		` AND last_version = $7 AND current_version = $8 AND deleted_at IS NULL RETURNING last_version`
	if err := tx.QueryRow(ctx, allocate, append(args, allocated, version)...).Scan(&allocated); err != nil {
		return 0, fmt.Errorf("advance Vault version allocator: %w", err)
	}
	return allocated, nil
}

// CommitVaultIntent publishes an authoritatively confirmed CAS by the same actor.
// The calling service obtains proof of the exact reserved path and nonce prior to committing.
func (s *Store) CommitVaultIntent(ctx context.Context, confirmed VaultIntent) (*VaultIntent, error) {
	var intent *VaultIntent
	var published bool
	err := s.protected(ctx, confirmed.Address, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		if err := lockVaultEnvironment(ctx, tx, confirmed.Address); err != nil {
			return false, err
		}
		saved, err := readVaultIntent(ctx, tx, confirmed.Address, ` AND w.operation_id = $5`, confirmed.ID)
		if err != nil {
			return false, err
		}
		if saved == nil || saved.Actor != confirmed.Actor || saved.OwnerAccountID != confirmed.OwnerAccountID ||
			saved.Kind != confirmed.Kind || saved.Action != confirmed.Action || saved.ItemID != confirmed.ItemID ||
			saved.Nonce != confirmed.Nonce || saved.Path != confirmed.Path || saved.Version != confirmed.Version ||
			saved.ExpectedVersion != confirmed.ExpectedVersion {
			return false, ErrNotFound
		}
		intent = &saved.VaultIntent
		switch intent.State {
		case VaultIntentClosed:
			return true, nil
		case VaultIntentCommitted:
			return true, loadVaultReceiptItem(ctx, tx, intent)
		}
		intent.RequestID = confirmed.RequestID
		if err := publishVaultIntent(ctx, tx, intent); err != nil {
			return false, err
		}
		published = true
		return true, loadVaultReceiptItem(ctx, tx, intent)
	})
	if err != nil {
		return nil, err
	}
	if intent.State == VaultIntentClosed {
		return nil, ErrVaultIntentTerminal
	}
	// Publication changes the readable paths. A pass after reservation may
	// already have installed only the write and recovery permissions.
	if published {
		s.wakeVaultIntentProjection(ctx, intent)
	}
	return intent, nil
}

func publishVaultIntent(ctx context.Context, tx pgx.Tx, intent *VaultIntent) error {
	at, err := databaseCommitTime(ctx, tx)
	if err != nil {
		return err
	}
	itemArgs := append(intent.Address.args(), intent.Kind, intent.ItemID)
	if intent.Action != "delete" {
		const addVersion = `INSERT INTO iori.vault_versions
			(account_id, project_id, application_id, environment_id, kind, item_id, version, operation_id, path, keys, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`
		if _, err := tx.Exec(ctx, addVersion, append(itemArgs, intent.Version, intent.ID, intent.Path, intent.Keys, at)...); err != nil {
			return vaultWriteError("publish Vault version", err)
		}
		const advance = `UPDATE iori.vault_items SET current_version = $7, created_at = source_at
			WHERE ` + vaultItemScope + ` AND current_version IS NOT DISTINCT FROM NULLIF($8::bigint, 0)
			AND deleted_at IS NULL AND NOT abandoned AND last_version = $7`
		tag, err := tx.Exec(ctx, advance, append(itemArgs, intent.Version, intent.ExpectedVersion)...)
		if err != nil {
			return vaultWriteError("advance Vault item", err)
		}
		if tag.RowsAffected() != 1 {
			return ErrVaultVersionConflict
		}
	} else {
		if err := requireVaultItemUnused(ctx, tx, intent.Address, intent.Kind, intent.ItemID); err != nil {
			return err
		}
		const retire = `UPDATE iori.vault_items SET deleted_at = $7 WHERE ` + vaultItemScope +
			` AND current_version = $8 AND deleted_at IS NULL AND NOT abandoned`
		tag, err := tx.Exec(ctx, retire, append(itemArgs, at, intent.ExpectedVersion)...)
		if err != nil {
			return vaultWriteError("retire Vault item", err)
		}
		if tag.RowsAffected() != 1 {
			return ErrVaultVersionConflict
		}
	}
	const finish = `UPDATE iori.vault_intents AS w SET state = 'COMMITTED', committed_at = $6,
			audit_id = pg_catalog.gen_random_uuid(), request_id = $7
		WHERE ` + vaultIntentScope + ` AND operation_id = $5 AND state = 'PENDING' RETURNING audit_id::text`
	err = tx.QueryRow(ctx, finish, append(intent.Address.args(), intent.ID, at, intent.RequestID)...).Scan(&intent.AuditID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrVaultIntentTerminal
	}
	if err != nil {
		return vaultWriteError("commit Vault receipt and audit", err)
	}
	intent.State, intent.CommittedAt = VaultIntentCommitted, at
	return nil
}

// Until a trusted withdrawal cut exists, every declaration that referred to the item
// holds it, including history whose previously issued workload grants may still be live.
func requireVaultItemUnused(ctx context.Context, tx pgx.Tx, address Address, kind, itemID string) error {
	const query = `SELECT EXISTS (SELECT FROM iori.spec_revisions
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)
		AND spec @> jsonb_build_object('components', jsonb_build_array(jsonb_build_object('bindings',
			jsonb_build_array(jsonb_build_object('kind', $5::text, 'ref', jsonb_build_object('id', $6::text)))))))`
	var held bool
	err := tx.QueryRow(ctx, query, append(address.args(), kind, itemID)...).Scan(&held)
	if err != nil {
		return fmt.Errorf("check Vault binding holds: %w", err)
	}
	if held {
		return ErrVaultItemInUse
	}
	return nil
}

func vaultWriteError(action string, err error) error {
	var postgres *pgconn.PgError
	if errors.As(err, &postgres) && postgres.Code == "23505" && postgres.SchemaName == "iori" {
		switch postgres.ConstraintName {
		case "vault_item_live_name":
			return ErrNameConflict
		case "vault_intent_active_slot":
			return ErrVaultIntentPending
		}
	}
	return fmt.Errorf("%s: %w", action, err)
}
