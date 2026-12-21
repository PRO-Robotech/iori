//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type cnpgIngressMigrations struct {
	namespaceUID string
	read         readMigrationNetworkIntents
	lookup       func(context.Context, string) (json.RawMessage, error)
	check        checkMigrationNetwork
	revoke       func(context.Context, dbordereffect.CNPGMigrationLeaseRequest) error
	readLease    dbordereffect.ReadCNPGMigrationLease
}

type cnpgMigrationCursor struct {
	After string `json:"after"`
	Limit int    `json:"limit"`
}

// Only PostgreSQL jsonb can reorder members or add insignificant spaces.
// Keep the canonical, byte-exact wire and Kubernetes annotation checks.
func decodeCNPGJournalIntent(raw []byte, namespace, id string) (cnpgMigrationNetworkIntent, bool) {
	var intent cnpgMigrationNetworkIntent
	if len(raw) >= 16384 || json.Unmarshal(raw, &intent) != nil || !intent.valid() ||
		intent.targetNamespaceUID() != namespace || intent.Lease.Key.DecisionID != id {
		return cnpgMigrationNetworkIntent{}, false
	}
	expected, err := json.Marshal(intent)
	if err != nil {
		return cnpgMigrationNetworkIntent{}, false
	}
	a, first := jcs.Transform(raw)
	b, second := jcs.Transform(expected)
	if first != nil || second != nil || !bytes.Equal(a, b) {
		return cnpgMigrationNetworkIntent{}, false
	}
	return intent, true
}

func (m *cnpgIngressMigrations) page(ctx context.Context, cursor cnpgMigrationCursor) ([]dbordereffect.CNPGMigrationNetworkRow, error) {
	if cursor.Limit < 1 || cursor.Limit > dbordereffect.CNPGMigrationReconcileLimit ||
		(cursor.After != "" && !jwsv1.ValidJTI(cursor.After)) {
		return nil, dborderowner.ErrDenied
	}
	rows, err := m.read(ctx, cursor.After, cursor.Limit)
	if err != nil || len(rows) > cursor.Limit {
		return nil, dborderowner.ErrUnavailable
	}
	result := make([]dbordereffect.CNPGMigrationNetworkRow, 0, len(rows))
	previous := cursor.After
	for _, row := range rows {
		if !jwsv1.ValidJTI(row.DecisionID) || row.DecisionID <= previous {
			return nil, dborderowner.ErrUnavailable
		}
		previous = row.DecisionID
		// A malformed row contributes only its cursor. Never copy arbitrary
		// journal JSON across the API, even when another lease on the page is valid.
		public := dbordereffect.CNPGMigrationNetworkRow{DecisionID: row.DecisionID}
		if intent, valid := decodeCNPGJournalIntent(row.Intent, m.namespaceUID, row.DecisionID); valid {
			public.Intent, err = json.Marshal(intent)
			if err != nil {
				return nil, dborderowner.ErrUnavailable
			}
		}
		result = append(result, public)
	}
	return result, nil
}

func (m *cnpgIngressMigrations) dispatch(ctx context.Context, msg cnpgIngressMessage) (any, error) {
	if msg.Action == cnpgMigrationPage {
		var cursor cnpgMigrationCursor
		if !decodeDatabaseOwnerPacket(msg.Body, &cursor) {
			return nil, dborderowner.ErrDenied
		}
		return m.page(ctx, cursor)
	}
	var asked cnpgMigrationNetworkIntent
	if !decodeDatabaseOwnerPacket(msg.Body, &asked) || !asked.valid() || asked.targetNamespaceUID() != m.namespaceUID ||
		(msg.Action != cnpgMigrationVerify && msg.Action != cnpgMigrationClosed) {
		return nil, dborderowner.ErrDenied
	}
	if msg.Action == cnpgMigrationClosed {
		record, err := m.readLease(ctx, asked.Lease)
		if err != nil {
			return nil, dborderowner.ErrUnavailable
		}
		if !record.Valid() || record.Request != asked.Lease {
			return nil, dborderowner.ErrDenied
		}
		switch record.Phase {
		case dbordereffect.CNPGMigrationRetired, dbordereffect.CNPGMigrationClosing:
			return struct{}{}, nil
		case dbordereffect.CNPGMigrationIssued:
		default:
			return nil, dborderowner.ErrDenied
		}
	}
	// An installed policy may be stale or copied. Recover the exact saved
	// witness independently before interpreting a denial as revocation.
	id := asked.Lease.Key.DecisionID
	raw, err := m.lookup(ctx, id)
	if err != nil {
		return nil, err
	}
	current, ok := decodeCNPGJournalIntent(raw, m.namespaceUID, id)
	if !ok || current != asked || !time.Now().Before(current.Lease.ExpiresAt) {
		return nil, dborderowner.ErrDenied
	}
	err = m.check(ctx, current)
	if unavailableIngressProof(err) {
		return nil, dborderowner.ErrUnavailable
	}
	denied := migrationNetworkWithdrawal(ctx, err)
	if msg.Action == cnpgMigrationVerify {
		if denied {
			return nil, dborderowner.ErrDenied
		}
		return struct{}{}, err
	}
	if !denied || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return struct{}{}, m.revoke(ctx, current.Lease)
}
