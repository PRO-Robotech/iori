// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestNativeJobPodPostgresReadsOnlyCurrentRegisteredPod(t *testing.T) {
	admin, ledger, _, wal, _ := nativeIssuanceFixture(t)
	cfg := installNativePodReadback(t, admin)
	ctx := t.Context()
	var observerRestricted bool
	const checkObserver = `SELECT NOT pg_catalog.has_schema_privilege(session_user, oid, 'USAGE')
		FROM pg_catalog.pg_namespace WHERE nspname = 'iori_job_pod_native'`
	if err := wal.observer.QueryRow(ctx, checkObserver).Scan(&observerRestricted); err != nil || !observerRestricted {
		t.Fatalf("fixture observer must have no admitted-Pod schema access: %v", err)
	}
	publishNativeJobReadFixture(t, admin, wal, store.ContractJobOutcome)
	cfg.MaxConns = 1
	reader, err := jobledger.OpenNativeJobPodPostgres(ctx, cfg, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	const account = "acc0123456789abcdefg"
	approval := nativeReceiptApproval(account, "ien-0123456789abcdefg")
	approval.Job.OwnerID, approval.Job.ControllerID = "native-jobs", "sva00000000000000001"
	q := jobledger.NativeJobPodQuery{Namespace: account, NamespaceUID: approval.Scope.NamespaceUID,
		ServiceAccount: approval.Scope.ApplicationID, ServiceAccountUID: approval.Scope.ServiceAccountUID,
		PodName: approval.Query.PodName, PodUID: approval.Query.PodUID}
	if got, err := reader.ReadAdmittedPod(ctx, q); !errors.Is(err, jobledger.ErrUnavailable) || got != nil || wal.confirms.Load() != 0 {
		t.Fatalf("an unpublished Pod contract permitted a database read: %v", err)
	}
	publishNativeJobReadFixture(t, admin, wal, store.ContractJobPod)
	if got, err := reader.ReadAdmittedPod(ctx, q); err != nil || got != nil || wal.confirms.Load() != 1 {
		t.Fatalf("unregistered Pod had readback: %v", err)
	}
	_, gate := reserveNativeReceiptFixture(t, admin, ledger, approval)
	got, err := reader.ReadAdmittedPod(ctx, q)
	if err != nil || got == nil || got.Query != q || got.Run.Gate != gate || got.Run.Key.RunKey != approval.Job.RunKey ||
		got.Run.DefinitionDigest != approval.Job.DefinitionDigest || got.Run.ChangeDigest != approval.Job.ChangeDigest ||
		got.Run.JobUID != approval.Job.UID || got.Run.Slot.Name != approval.Job.Name || got.Admission.AdmissionUID != approval.Query.PodUID ||
		got.Admission.ShapeDigest != approval.Scope.ProfileDigest || got.ActivationID != issuanceUUID("b") ||
		got.Admission.CreatorUID != issuanceUUID("c") || wal.confirms.Load() != 2 {
		t.Fatalf("authoritative readback was unavailable after %d WAL confirmations: %v", wal.confirms.Load(), err)
	}
	for name, alter := range map[string]func(*jobledger.NativeJobPodQuery){
		"other namespace":               func(q *jobledger.NativeJobPodQuery) { q.Namespace = "acc00000000000000002" },
		"other namespace lifetime":      func(q *jobledger.NativeJobPodQuery) { q.NamespaceUID = issuanceUUID("d") },
		"other ServiceAccount":          func(q *jobledger.NativeJobPodQuery) { q.ServiceAccount = "iap-00000000000000002" },
		"other ServiceAccount lifetime": func(q *jobledger.NativeJobPodQuery) { q.ServiceAccountUID = issuanceUUID("e") },
		"other Pod":                     func(q *jobledger.NativeJobPodQuery) { q.PodName = "other-attempt" },
		"other Pod lifetime":            func(q *jobledger.NativeJobPodQuery) { q.PodUID = issuanceUUID("f") },
	} {
		t.Run(name, func(t *testing.T) {
			changed := q
			alter(&changed)
			if result, err := reader.ReadAdmittedPod(t.Context(), changed); err != nil || result != nil {
				t.Fatalf("foreign Pod selection was usable: %v", err)
			}
		})
	}
	wal.reject.Store(true)
	if got, err := reader.ReadAdmittedPod(ctx, q); !errors.Is(err, jobledger.ErrUnavailable) || got != nil {
		t.Fatalf("unconfirmed WAL exposed an admitted Pod: %v", err)
	}
	wal.reject.Store(false)
	checkNativeJobReadPublication(t, admin, wal, store.ContractJobPod, func(ctx context.Context) (*jobledger.NativeJobPodReceipt, error) {
		return reader.ReadAdmittedPod(ctx, q)
	},
		nativeJobReadDrift{"direct column read grant",
			`GRANT SELECT (pod_uid) ON iori_job_ledger.pod_attempts TO iori_job_pod_reader_runtime`,
			`REVOKE SELECT (pod_uid) ON iori_job_ledger.pod_attempts FROM iori_job_pod_reader_runtime`},
		nativeJobReadDrift{"disabled Pod attempt guard",
			`ALTER TABLE iori_job_ledger.pod_attempts DISABLE TRIGGER guard_pod_attempt`,
			`ALTER TABLE iori_job_ledger.pod_attempts ENABLE ALWAYS TRIGGER guard_pod_attempt`},
	)
	t.Run("execute-only SQL access", func(t *testing.T) {
		role, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer role.Close()
		if _, err := role.Exec(t.Context(), `SELECT * FROM iori_job_ledger.pod_attempts`); issuanceSQLState(err) != "42501" {
			t.Fatal("the Pod reader gained direct ledger access")
		}
		if _, err := role.Exec(t.Context(), `SELECT * FROM iori_job_issuance_native.confirm_native_receipt(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)`); issuanceSQLState(err) != "42501" {
			t.Fatal("the Pod reader gained issuance readback")
		}
	})
	gate.Open = false
	gate.Pair.Revision++
	if _, err := ledger.Close(ctx, gate); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.ReadAdmittedPod(ctx, q); err != nil || got != nil {
		t.Fatalf("closing the exact gate retained Pod readback: %v", err)
	}
}

func installNativePodReadback(t *testing.T, admin *pgxpool.Pool) *pgxpool.Config {
	t.Helper()
	ctx := t.Context()
	const bootstrap = `CREATE ROLE iori_job_pod_reader_owner NOLOGIN;
		CREATE ROLE iori_job_pod_reader_runtime NOLOGIN;
		CREATE ROLE iori_job_pod_reader LOGIN IN ROLE iori_job_pod_reader_runtime;
		GRANT CREATE ON DATABASE iori TO iori_job_pod_reader_owner;
		GRANT USAGE ON SCHEMA iori_job_plan, iori_job_ledger TO iori_job_pod_reader_owner;
		GRANT SELECT ON iori_job_plan.approved_plans, iori_job_ledger.pod_attempts, iori_job_ledger.pod_admission_lifetimes,
			iori_job_ledger.pod_admission_activations, iori_job_ledger.runs, iori_job_ledger.gates TO iori_job_pod_reader_owner;
		GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_job_pod_reader_runtime;`
	if _, err := admin.Exec(ctx, bootstrap, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), `DROP OWNED BY iori_job_pod_reader_owner, iori_job_pod_reader_runtime;
			DROP ROLE iori_job_pod_reader, iori_job_pod_reader_owner, iori_job_pod_reader_runtime;`, pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Error(err)
		}
	})
	migration, err := os.ReadFile("../../deploy/postgresql/20261220120000_kind_job_admitted_pod_readback.sql")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := admin.Exec(ctx, "SET ROLE iori_job_pod_reader_owner;"+string(migration)+"RESET ROLE;", pgx.QueryExecModeSimpleProtocol); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admin.Exec(ctx, `REVOKE CREATE ON DATABASE iori FROM iori_job_pod_reader_owner`); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=iori_job_pod_reader dbname=iori sslmode=disable", os.Getenv("IORI_DL01_SOCKET")))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
