// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestNativeJobOutcomePostgresUsesExactExecuteOnlyRole(t *testing.T) {
	admin, ledger, _, wal, _ := nativeIssuanceFixture(t)
	ctx := t.Context()
	const account = "acc0123456789abcdefg"
	approval := nativeReceiptApproval(account, "ien-0123456789abcdefg")
	approval.Job.OwnerID = "native-jobs"
	approval.Job.ControllerID = "sva00000000000000001"
	_, gate := reserveNativeReceiptFixture(t, admin, ledger, approval)
	key := jobledger.Key{InstallationID: gate.Scope.InstallationID, Address: gate.Scope.Address, ComponentID: approval.Scope.ComponentID,
		RunKey: approval.Job.RunKey}
	entry, err := ledger.Read(ctx, key)
	if err != nil || entry == nil {
		t.Fatalf("read fixture Job: %v", err)
	}
	coverage, err := ledger.ReadNativePodAdmission(ctx, account, approval.Scope.NamespaceUID)
	if err != nil || coverage == nil || coverage.ID != issuanceUUID("b") || coverage.Admission.CreatorUID != issuanceUUID("c") ||
		coverage.Admission.ProfileDigest != approval.Scope.ProfileDigest {
		t.Fatalf("read exact admission activation: %v", err)
	}
	if retained, err := ledger.RetainsNativeJobNamespace(ctx, account, approval.Scope.NamespaceUID); err != nil || !retained {
		t.Fatalf("installed activation did not retain that namespace: %v", err)
	}
	if other, err := ledger.ReadNativePodAdmission(ctx, account, issuanceUUID("d")); err != nil || other != nil {
		t.Fatalf("other namespace lifetime received the activation: %v", err)
	}
	cfg, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=iori_job_outcome_reader dbname=iori sslmode=disable", os.Getenv("IORI_DL01_SOCKET")))
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = 1
	reader, err := jobledger.OpenNativeOutcomePostgres(ctx, cfg, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	query := jobledger.NativeJobOutcomeQuery{Key: key, Pair: gate.Pair, ControllerID: gate.ControllerID,
		DefinitionDigest: approval.Job.DefinitionDigest, ExecutionEvidenceRef: "terminal-execution"}
	if got, err := reader.ReadNativeOutcome(ctx, query); !errors.Is(err, jobledger.ErrUnavailable) || got != nil || wal.confirms.Load() != 0 {
		t.Fatalf("an unpublished outcome contract permitted a database read: %v", err)
	}
	publishNativeJobReadFixture(t, admin, wal, store.ContractJobOutcome)
	if got, err := reader.ReadNativeOutcome(ctx, query); err != nil || got != nil || wal.confirms.Load() != 1 {
		t.Fatalf("unobserved Job produced terminal evidence: %v", err)
	}
	terminal := jobledger.TerminalOutcome{State: jobledger.Succeeded, RuntimeImageDigest: "sha256:" + strings.Repeat("e", 64),
		ExecutionEvidenceRef: query.ExecutionEvidenceRef, OutcomeRef: "terminal-outcome", CompletedAt: time.Now().UTC().Add(-time.Second).Truncate(time.Millisecond),
		Bindings: []jobledger.OutcomeBinding{}}
	written, err := ledger.RecordOutcome(ctx, gate, entry.Ticket, approval.Job.UID, terminal)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.ReadNativeOutcome(ctx, query)
	if err != nil || got == nil {
		t.Fatalf("exact terminal evidence unavailable after %d WAL confirmations: %v", wal.confirms.Load(), err)
	}
	if got.Ticket != written.Ticket || got.JobUID != written.JobUID || got.Outcome.State != terminal.State ||
		!got.Outcome.CompletedAt.Equal(terminal.CompletedAt) || wal.confirms.Load() != 2 {
		t.Fatal("readback changed the confirmed terminal evidence")
	}
	for name, alter := range map[string]func(*jobledger.NativeJobOutcomeQuery){
		"different Environment": func(q *jobledger.NativeJobOutcomeQuery) { q.Key.Address.EnvironmentID = "ien-0123456789abcdefh" },
		"different controller":  func(q *jobledger.NativeJobOutcomeQuery) { q.ControllerID = "sva00000000000000002" },
		"different revision":    func(q *jobledger.NativeJobOutcomeQuery) { q.Pair.Revision++ },
		"different execution":   func(q *jobledger.NativeJobOutcomeQuery) { q.ExecutionEvidenceRef = "other-execution" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := query
			alter(&changed)
			if got, err := reader.ReadNativeOutcome(ctx, changed); err != nil || got != nil {
				t.Fatalf("unrelated outcome selector reached the terminal record: %v", err)
			}
		})
	}
	wal.reject.Store(true)
	if got, err := reader.ReadNativeOutcome(ctx, query); !errors.Is(err, jobledger.ErrUnavailable) || got != nil {
		t.Fatalf("missing WAL confirmation exposed a terminal record: %v", err)
	}
	wal.reject.Store(false)
	checkNativeJobReadPublication(t, admin, wal, store.ContractJobOutcome, func(ctx context.Context) (*jobledger.OutcomeRecord, error) {
		return reader.ReadNativeOutcome(ctx, query)
	},
		nativeJobReadDrift{"direct table read grant",
			`GRANT SELECT ON iori_job_ledger.outcomes TO iori_job_outcome_read_runtime`,
			`REVOKE SELECT ON iori_job_ledger.outcomes FROM iori_job_outcome_read_runtime`},
		nativeJobReadDrift{"outcome guard enabled only on origin",
			`ALTER TABLE iori_job_ledger.outcomes ENABLE TRIGGER guard_outcome`,
			`ALTER TABLE iori_job_ledger.outcomes ENABLE ALWAYS TRIGGER guard_outcome`},
	)
	t.Run("execute-only SQL access", func(t *testing.T) {
		conn, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Exec(t.Context(), `SELECT * FROM iori_job_ledger.outcomes`); issuanceSQLState(err) != "42501" {
			t.Fatal("reader gained direct access to outcome tables")
		}
	})
	gate.Open = false
	gate.Pair.Revision++
	if _, err := ledger.Close(ctx, gate); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.ReadNativeOutcome(ctx, query); err != nil || got != nil {
		t.Fatalf("closed scope retained current terminal evidence: %v", err)
	}
}
