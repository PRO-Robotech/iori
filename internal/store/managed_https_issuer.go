// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	maxManagedIssuerPayload = 16 << 10
	maxManagedIssuerPage    = 128
)

var (
	ErrManagedIssuerConflict = errors.New("managed HTTPS issuer assignment changed")
	errInvalidManagedIssuer  = errors.New("invalid managed HTTPS issuer assignment")
	managedIssuerDigest      = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

type ManagedIssuerSlot struct {
	InstallationID string
	Address        Address
	ComponentID    string
}

// ManagedIssuerRecord pairs the immutable API intent with its current result.
// Payload contains the original JSON bytes. IssuerUID can be carried forward
// from the previous intent while the new intent is still pending.
type ManagedIssuerRecord struct {
	Slot                                                         ManagedIssuerSlot
	Generation, Revision                                         int64
	TargetsDigest, SpecDigest, DeploymentUID, ID, Digest, Action string
	IssuerUID                                                    string
	Payload                                                      []byte
	Completed                                                    bool
}

const selectManagedIssuer = `SELECT installation_id, account_id, project_id, application_id,
	environment_id, component_id, generation, revision, targets_digest, spec_digest, deployment_uid,
	id, digest, action, issuer_uid, payload, completed FROM iori.managed_https_issuer_current`

// ReadManagedIssuer returns the current assignment, including a retirement
// tombstone, or nil after a confirmed read of an empty slot.
func (s *Store) ReadManagedIssuer(ctx context.Context, slot ManagedIssuerSlot) (*ManagedIssuerRecord, error) {
	if !slot.valid() {
		return nil, errInvalidManagedIssuer
	}
	const query = selectManagedIssuer + ` WHERE (installation_id, account_id, project_id, application_id,
		environment_id, component_id) = ($1, $2, $3, $4, $5, $6)`
	ctx = withWALOperation(ctx, "read_managed_https_issuer")
	return s.readManagedIssuer(ctx, query, slot.args()...)
}

// ReadManagedIssuerRef finds a current installation-scoped reference. An old
// reference cannot address its successor or obtain an obsolete assignment.
func (s *Store) ReadManagedIssuerRef(ctx context.Context, installation, id, digest string) (*ManagedIssuerRecord, error) {
	if !jwsv1.ValidID(installation) || !jwsv1.ValidJTI(id) || !managedIssuerDigest.MatchString(digest) {
		return nil, errInvalidManagedIssuer
	}
	const query = selectManagedIssuer + ` WHERE installation_id = $1 AND id = $2 AND digest = $3`
	ctx = withWALOperation(ctx, "read_managed_https_issuer_ref")
	return s.readManagedIssuer(ctx, query, installation, id, digest)
}

func (s *Store) readManagedIssuer(ctx context.Context, query string, args ...any) (*ManagedIssuerRecord, error) {
	var record ManagedIssuerRecord
	var found bool
	err := WithWALLocalFlush(ctx, s.requestPool(ctx), s.authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		var err error
		record, err = scanManagedIssuer(tx.QueryRow(ctx, query, args...))
		found = err == nil
		if errors.Is(err, pgx.ErrNoRows) {
			return true, nil
		}
		return true, err
	})
	if err != nil || !found {
		return nil, err
	}
	return &record, nil
}

// ListManagedIssuers pages reconcilable intents by ascending ID. An empty
// afterID starts a new sweep. Completed ensures are included for rechecks.
func (s *Store) ListManagedIssuers(ctx context.Context, installation, afterID string, limit int) ([]ManagedIssuerRecord, error) {
	if !jwsv1.ValidID(installation) || (afterID != "" && !jwsv1.ValidJTI(afterID)) || limit < 1 || limit > maxManagedIssuerPage {
		return nil, errInvalidManagedIssuer
	}
	ctx = withWALOperation(ctx, "list_managed_https_issuers")
	const query = selectManagedIssuer + `
		WHERE installation_id = $1 AND id > $2 AND (action = 'ensure' OR NOT completed)
		ORDER BY id LIMIT $3`
	var records []ManagedIssuerRecord
	err := WithWALLocalFlush(ctx, s.requestPool(ctx), s.authority, pgx.RepeatableRead, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		rows, err := tx.Query(ctx, query, installation, afterID, limit)
		if err != nil {
			return false, err
		}
		records, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ManagedIssuerRecord, error) {
			return scanManagedIssuer(row)
		})
		return true, err
	})
	if err != nil {
		return nil, err
	}
	return records, nil
}

// CompareManagedIssuer replaces an exact current record. SQL serializes
// mutations of a slot and preserves each intent's ID, digest and payload.
func (s *Store) CompareManagedIssuer(ctx context.Context, previous *ManagedIssuerRecord, next ManagedIssuerRecord) error {
	if !next.valid() || (previous != nil && !previous.valid()) {
		return errInvalidManagedIssuer
	}
	var expected ManagedIssuerRecord
	if previous != nil {
		if previous.Slot != next.Slot {
			return ErrManagedIssuerConflict
		}
		expected = *previous
	}
	ctx = withWALOperation(ctx, "compare_managed_https_issuer")
	const query = `SELECT iori.compare_managed_https_issuer(
		CASE WHEN $1 THEN ROW($2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,true)::iori.managed_https_issuers END,
		ROW($19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,true)::iori.managed_https_issuers)`
	args := append([]any{previous != nil}, expected.args()...)
	return s.writeManagedIssuer(ctx, query, append(args, next.args()...)...)
}

// ReportManagedIssuer completes the exact intent with the observed Issuer UID.
// A replay must refer to the same intent and preserve any recorded UID.
func (s *Store) ReportManagedIssuer(ctx context.Context, current ManagedIssuerRecord, uid string) error {
	if !current.valid() || !validManagedIssuerUID(uid) || uid == current.DeploymentUID {
		return errInvalidManagedIssuer
	}
	ctx = withWALOperation(ctx, "report_managed_https_issuer")
	const query = `SELECT iori.report_managed_https_issuer(
		ROW($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,true)::iori.managed_https_issuers, $18)`
	return s.writeManagedIssuer(ctx, query, append(current.args(), uid)...)
}

func (s *Store) writeManagedIssuer(ctx context.Context, query string, args ...any) error {
	return WithWALLocalFlush(ctx, s.requestPool(ctx), s.authority, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		var ok bool
		if err := tx.QueryRow(ctx, query, args...).Scan(&ok); err != nil {
			return false, err
		}
		if !ok {
			return false, ErrManagedIssuerConflict
		}
		return true, nil
	})
}

func (slot ManagedIssuerSlot) valid() bool {
	a := slot.Address
	return jwsv1.ValidID(slot.InstallationID) && ids.IsValid(a.AccountID, "acc") && ids.IsValid(a.ProjectID, "prj") &&
		jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID) && spec.ValidComponentID(slot.ComponentID)
}

func (r ManagedIssuerRecord) valid() bool {
	return r.Slot.valid() && r.Generation > 0 && r.Generation <= jwsv1.MaxSafeEpoch &&
		r.Revision > 0 && r.Revision <= jwsv1.MaxSafeEpoch && validManagedIssuerUID(r.DeploymentUID) &&
		jwsv1.ValidJTI(r.ID) && managedIssuerDigest.MatchString(r.Digest) && managedIssuerDigest.MatchString(r.TargetsDigest) &&
		managedIssuerDigest.MatchString(r.SpecDigest) && (r.Action == "ensure" || r.Action == "retire") &&
		(r.IssuerUID != "" || (!r.Completed && r.Action == "ensure")) && r.IssuerUID != r.DeploymentUID &&
		(r.IssuerUID == "" || validManagedIssuerUID(r.IssuerUID)) &&
		len(r.Payload) <= maxManagedIssuerPayload && utf8.Valid(r.Payload) && json.Valid(r.Payload)
}

func validManagedIssuerUID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func (slot ManagedIssuerSlot) args() []any {
	return []any{slot.InstallationID, slot.Address.AccountID, slot.Address.ProjectID,
		slot.Address.ApplicationID, slot.Address.EnvironmentID, slot.ComponentID}
}

func (r ManagedIssuerRecord) args() []any {
	return append(r.Slot.args(), r.Generation, r.Revision, r.TargetsDigest, r.SpecDigest,
		r.DeploymentUID, r.ID, r.Digest, r.Action, r.IssuerUID, r.Payload, r.Completed)
}

func scanManagedIssuer(row interface{ Scan(...any) error }) (ManagedIssuerRecord, error) {
	var r ManagedIssuerRecord
	slot, a := &r.Slot, &r.Slot.Address
	err := row.Scan(&slot.InstallationID, &a.AccountID, &a.ProjectID, &a.ApplicationID, &a.EnvironmentID,
		&slot.ComponentID, &r.Generation, &r.Revision, &r.TargetsDigest, &r.SpecDigest, &r.DeploymentUID,
		&r.ID, &r.Digest, &r.Action, &r.IssuerUID, &r.Payload, &r.Completed)
	if err == nil && !r.valid() {
		return ManagedIssuerRecord{}, errInvalidManagedIssuer
	}
	return r, err
}
