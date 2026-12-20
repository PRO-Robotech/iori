// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

const nativeReceiptReadLogin = "iori_job_issuance_reader"

var nativeReceiptReadAccess = nativeReceiptAccess{
	login: nativeReceiptReadLogin, role: "iori_job_issuance_native_reader",
	function:   "iori_job_issuance_native.confirm_native_receipt(text,text,text,text,text,uuid,text,uuid,uuid,text)",
	bodyDigest: "5c954c22303bfda092ac65a711d92f7fc0ad31046da72c77b394846b33d1a326", volatility: "s",
}

// NativeReceiptReader confirms a Prepare marker through a separate SQL login.
// The lookup is historical so terminal observation can outlive the open gate.
type NativeReceiptReader struct {
	pool *pgxpool.Pool
	wal  store.WALAuthority
}

func OpenNativeReceiptReader(ctx context.Context, config *pgxpool.Config, wal store.WALAuthority) (*NativeReceiptReader, error) {
	pool, err := openNativeReceiptPool(ctx, config, wal, nativeReceiptReadAccess)
	if err != nil {
		return nil, err
	}
	return &NativeReceiptReader{pool: pool, wal: wal}, nil
}

func (r *NativeReceiptReader) Close() { r.pool.Close() }

func (r *NativeReceiptReader) ConfirmReceipt(ctx context.Context, q ReceiptLookup) (Receipt, error) {
	if r == nil || r.pool == nil || ctx == nil || ctx.Err() != nil || q.Scope.InstallationID != "iori-mvp" ||
		q.Scope.ClusterID != "iori-kind" || q.Job.TargetID != "native-jobs" || q.Scope.VaultNamespace != "" || !q.valid() {
		return Receipt{}, ErrUnavailable
	}
	expectedBindings, err := projectBindings(q.Scope.VaultNamespace, q.Bindings)
	if err != nil {
		return Receipt{}, ErrUnavailable
	}
	slot, marker := q.slot(), q.Marker
	const lookup = `SELECT recorded_at, metadata FROM iori_job_issuance_native.confirm_native_receipt(
		$1, $2, $3, $4, $5, $6::text::uuid, $7, $8::text::uuid, $9::text::uuid, $10)`
	var recordedAt time.Time
	err = store.WithWALLocalFlush(ctx, r.pool, r.wal, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
		if err := admitNativeReceiptAccess(ctx, tx, nativeReceiptReadAccess); err != nil {
			return false, err
		}
		var raw []byte
		err := tx.QueryRow(ctx, lookup, slot.AccountID, slot.ProjectID, slot.ApplicationID, slot.EnvironmentID, slot.ComponentID,
			marker.AttemptID, q.Job.RunKey, q.Job.UID, q.Pod.PodUID, marker.ReceiptDigest).Scan(&recordedAt, &raw)
		defer clear(raw)
		if err != nil || !q.matches(raw, expectedBindings) || recordedAt.Year() < 1970 || recordedAt.Year() >= 10000 {
			return false, ErrUnavailable
		}
		return true, admitNativeReceiptAccess(ctx, tx, nativeReceiptReadAccess)
	})
	if err != nil || ctx.Err() != nil {
		return Receipt{}, ErrUnavailable
	}
	return Receipt{Digest: marker.ReceiptDigest, RecordedAt: recordedAt.UTC()}, nil
}
