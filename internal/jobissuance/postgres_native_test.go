// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func TestNativeJobIssuancePostgresRequiresCurrentRegisteredPodAndPlan(t *testing.T) {
	admin, ledger, writer, wal, _ := nativeIssuanceFixture(t)
	ctx := t.Context()
	const account = "acc0123456789abcdefg"
	first := nativeReceiptApproval(account, "ien-0123456789abcdefg")
	second := nativeReceiptApproval(account, "ien-0123456789abcdefh")
	second.Query.PodUID, second.Job.UID = issuanceUUID("6"), issuanceUUID("7")
	second.RootControllerUID, second.PodOwnerUID = second.Job.UID, second.Job.UID
	firstBinding, firstGate := reserveNativeReceiptFixture(t, admin, ledger, first)
	secondBinding, _ := reserveNativeReceiptFixture(t, admin, ledger, second)
	build := func(id string, current workloadgrant.Approval, binding workloaddelivery.Binding) Attempt {
		t.Helper()
		attempt, err := NewAttempt(id, current.Job.TargetID, current, []workloaddelivery.Binding{binding})
		if err != nil {
			t.Fatal(err)
		}
		return attempt
	}
	attempt := build(issuanceUUID("8"), first, firstBinding)
	other := build(attempt.attemptID, second, secondBinding)
	firstReceipt, err := writer.Record(ctx, attempt)
	if err != nil || !firstReceipt.Matches(attempt) || wal.confirms.Load() != 1 {
		t.Fatalf("current Pod did not receive a WAL-confirmed issuance: %v", err)
	}
	replay, err := writer.Record(ctx, attempt)
	if err != nil || replay != firstReceipt || wal.confirms.Load() != 2 {
		t.Fatalf("exact replay changed receipt or bypassed WAL: %v", err)
	}
	if receipt, err := writer.Record(ctx, other); err != nil || !receipt.Matches(other) || receipt == firstReceipt {
		t.Fatalf("independently admitted sibling Environment could not use the installed role: %v", err)
	}
	for name, alter := range map[string]func(*workloadgrant.Approval, *workloaddelivery.Binding){
		"different Pod": func(a *workloadgrant.Approval, _ *workloaddelivery.Binding) { a.Query.PodUID = second.Query.PodUID },
		"different SA UID": func(a *workloadgrant.Approval, _ *workloaddelivery.Binding) {
			a.Scope.ServiceAccountUID = issuanceUUID("d")
		},
		"different Environment": func(a *workloadgrant.Approval, _ *workloaddelivery.Binding) {
			a.Scope.EnvironmentID = second.Scope.EnvironmentID
		},
		"different KV key":   func(_ *workloadgrant.Approval, b *workloaddelivery.Binding) { b.Key = "wrong-key" },
		"different revision": func(a *workloadgrant.Approval, _ *workloaddelivery.Binding) { a.Scope.Revision = "13" },
	} {
		t.Run(name, func(t *testing.T) {
			changed, binding := first, firstBinding
			alter(&changed, &binding)
			if name == "different Environment" {
				key := jobledger.Key{InstallationID: changed.Scope.InstallationID, ComponentID: changed.Scope.ComponentID,
					RunKey: changed.Job.RunKey, Address: store.Address{AccountID: changed.Scope.AccountID, ProjectID: changed.Scope.ProjectID,
						ApplicationID: changed.Scope.ApplicationID, EnvironmentID: changed.Scope.EnvironmentID}}
				changed.Job.Name = jobledger.JobName(key)
			}
			if receipt, err := writer.Record(ctx, build(issuanceUUID("9"), changed, binding)); err != ErrUnavailable || receipt != (Receipt{}) {
				t.Fatalf("unapproved data reached a receipt: %v", err)
			}
		})
	}
	// The same open run cannot replay an attempt with a different authenticated
	// CREATE audit receipt, even when all SQL coordinates still match.
	changedAudit := first
	changedAudit.AuditID = issuanceUUID("e")
	if receipt, err := writer.Record(ctx, build(attempt.attemptID, changedAudit, firstBinding)); err != ErrConflict || receipt != (Receipt{}) {
		t.Fatalf("alternate audit evidence replayed an attempt: %v", err)
	}
	if _, err := writer.pool.Exec(ctx, `SELECT metadata FROM iori_job_issuance_native.receipts`); issuanceSQLState(err) != "42501" {
		t.Fatalf("native runtime gained direct secret locator readback: %v", err)
	}
	var count int
	var redacted bool
	if err := admin.QueryRow(ctx, `SELECT count(*), bool_and(position($1 IN convert_from(metadata,'UTF8')) = 0)
		FROM iori_job_issuance_native.receipts`, firstBinding.Path).Scan(&count, &redacted); err != nil || count != 2 || !redacted {
		t.Fatalf("rejected selection mutated the immutable receipt set: count %d err=%v", count, err)
	}
	wal.reject.Store(true)
	uncertain := build(issuanceUUID("a"), first, firstBinding)
	if receipt, err := writer.Record(ctx, uncertain); err != ErrUnavailable || receipt != (Receipt{}) {
		t.Fatalf("uncertain WAL escaped the writer: %v", err)
	}
	wal.reject.Store(false)
	if receipt, err := writer.Record(ctx, uncertain); err != nil || !receipt.Matches(uncertain) {
		t.Fatalf("WAL-confirmed recovery of the same attempt failed: %v", err)
	}
	firstGate.Open = false
	firstGate.Pair.Revision++
	if _, err := ledger.Close(ctx, firstGate); err != nil {
		t.Fatal(err)
	}
	if receipt, err := writer.Record(ctx, attempt); err != ErrUnavailable || receipt != (Receipt{}) {
		t.Fatalf("closed Job gate replayed a receipt: %v", err)
	}
	checkNativeReceiptPublication(t, admin, writer.pool, wal, store.ContractJobReceiptWrite, func(ctx context.Context) (Receipt, error) {
		return writer.Record(ctx, other)
	}, `GRANT SELECT ON iori_job_issuance_native.receipts TO iori_job_issuance_native_runtime`,
		`REVOKE SELECT ON iori_job_issuance_native.receipts FROM iori_job_issuance_native_runtime`)
}

func TestNativeJobIssuancePostgresConfirmsHistoricalMarker(t *testing.T) {
	admin, ledger, writer, wal, reader := nativeIssuanceFixture(t)
	ctx := t.Context()
	approval := nativeReceiptApproval("acc0123456789abcdefg", "ien-0123456789abcdefg")
	binding, gate := reserveNativeReceiptFixture(t, admin, ledger, approval)
	attempt, lookup := issuanceLookup(t, approval, []workloaddelivery.Binding{binding})
	if got, err := reader.ConfirmReceipt(ctx, lookup); err != ErrUnavailable || got != (Receipt{}) {
		t.Fatalf("unissued native marker was confirmed: %v", err)
	}
	written, err := writer.Record(ctx, attempt)
	if err != nil || wal.confirms.Load() != 1 {
		t.Fatalf("native issuance fixture was not WAL confirmed: %v", err)
	}
	gate.Open = false
	gate.Pair.Revision++
	if _, err := ledger.Close(ctx, gate); err != nil {
		t.Fatal(err)
	}
	if got, err := reader.ConfirmReceipt(ctx, lookup); err != nil || got != written || wal.confirms.Load() != 2 {
		t.Fatalf("closed run did not retain its exact Prepare receipt: %v", err)
	}
	for name, alter := range map[string]func(*ReceiptLookup){
		"different audit ID": func(q *ReceiptLookup) { q.AuditID = issuanceUUID("d") },
		"different revision": func(q *ReceiptLookup) { q.Scope.Revision = "13" },
		"different Pod": func(q *ReceiptLookup) {
			q.Pod.PodUID = issuanceUUID("d")
			q.Marker.Pod = q.Pod
		},
		"different receipt digest": func(q *ReceiptLookup) { q.Marker.ReceiptDigest = "sha256:" + strings.Repeat("a", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := lookup
			alter(&changed)
			if got, err := reader.ConfirmReceipt(ctx, changed); err != ErrUnavailable || got != (Receipt{}) {
				t.Fatalf("unrecognized marker exposed a receipt: %v", err)
			}
		})
	}
	if _, err := reader.pool.Exec(ctx, `SELECT metadata FROM iori_job_issuance_native.receipts`); issuanceSQLState(err) != "42501" {
		t.Fatalf("terminal reader gained direct table readback: %v", err)
	}
	if _, err := reader.pool.Exec(ctx, `SELECT iori_job_issuance_native.record_native_receipt($1::bytea)`, []byte(attempt.canonical)); issuanceSQLState(err) != "42501" {
		t.Fatalf("terminal reader reached the writer: %v", err)
	}
	if _, err := writer.pool.Exec(ctx, `SELECT iori_job_issuance_native.confirm_native_receipt('', '', '', '', '', NULL, '', NULL, NULL, '')`); issuanceSQLState(err) != "42501" {
		t.Fatalf("issuance writer could read historical receipts: %v", err)
	}
	wal.reject.Store(true)
	if got, err := reader.ConfirmReceipt(ctx, lookup); err != ErrUnavailable || got != (Receipt{}) || wal.confirms.Load() != 3 {
		t.Fatalf("unconfirmed WAL exposed a historical receipt: %v", err)
	}
	wal.reject.Store(false)
	checkNativeReceiptPublication(t, admin, reader.pool, wal, store.ContractJobReceiptRead, func(ctx context.Context) (Receipt, error) {
		return reader.ConfirmReceipt(ctx, lookup)
	}, `GRANT SELECT ON iori_job_issuance_native.receipts TO iori_job_issuance_native_reader`,
		`REVOKE SELECT ON iori_job_issuance_native.receipts FROM iori_job_issuance_native_reader`)
}

func nativeReceiptApproval(account, environment string) workloadgrant.Approval {
	approval := receiptApprovalInEnvironment(account, environment)
	approval.Scope.InstallationID, approval.Scope.ClusterID, approval.Scope.ProjectID = "iori-mvp", "iori-kind", "prj0123456789abcdefg"
	approval.Scope.VaultNamespace, approval.Scope.AssignmentGeneration = "", "1"
	approval.Job.TargetID, approval.FenceTargetID = "native-jobs", "native-jobs"
	key := jobledger.Key{InstallationID: approval.Scope.InstallationID, ComponentID: approval.Scope.ComponentID, RunKey: approval.Job.RunKey,
		Address: store.Address{AccountID: account, ProjectID: approval.Scope.ProjectID, ApplicationID: approval.Scope.ApplicationID, EnvironmentID: environment}}
	approval.Job.Name = jobledger.JobName(key)
	approval.Job.ChangeDigest = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(`{"metadata":{}}`)))
	_, approval.ProtectedTargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: approval.Job.TargetID}})
	return approval
}

func reserveNativeReceiptFixture(t *testing.T, admin *pgxpool.Pool, ledger *jobledger.Postgres, approval workloadgrant.Approval) (workloaddelivery.Binding, jobledger.Gate) {
	t.Helper()
	ctx := t.Context()
	scope, job := approval.Scope, approval.Job
	address := store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}
	gate := jobledger.Gate{Scope: jobledger.Scope{InstallationID: scope.InstallationID, OwnerID: job.OwnerID, TargetID: job.TargetID, Address: address},
		ControllerID: job.ControllerID, Pair: jobledger.Pair{Generation: 1, Revision: 12, TargetsDigest: approval.ProtectedTargetsDigest}}
	key := jobledger.Key{InstallationID: gate.Scope.InstallationID, Address: address, ComponentID: scope.ComponentID, RunKey: job.RunKey}
	template := []byte(`{"metadata":{}}`)
	image := "sha256:" + strings.Repeat("b", 64)
	ticket := jobledger.Ticket{Key: key, Scope: gate.Scope, Pair: gate.Pair, ControllerID: gate.ControllerID, DefinitionDigest: job.DefinitionDigest,
		ChangeDigest: job.ChangeDigest, ImageDigest: image, RunMarker: "run-" + strings.Repeat("a", 64), FenceMarker: "fence-" + strings.Repeat("b", 64),
		Slot: jobledger.Slot{ClusterID: scope.ClusterID, Namespace: address.AccountID, NamespaceUID: scope.NamespaceUID, Name: job.Name}}
	const creator = "system:serviceaccount:kube-system:job-controller"
	const grant = `INSERT INTO iori_job_ledger.pod_admission_activations (activation_id,installation_id,cluster_id,object_namespace,namespace_uid,profile_digest,creator_name,creator_uid)
		VALUES ($1::text::uuid,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`
	activation := issuanceUUID("b")
	creatorUID := issuanceUUID("c")
	if _, err := admin.Exec(ctx, grant, activation, scope.InstallationID, scope.ClusterID, address.AccountID,
		scope.NamespaceUID, scope.ProfileDigest, creator, creatorUID); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Close(ctx, gate); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.ReadClosedFence(ctx, gate); err != nil {
		t.Fatal(err)
	}
	opened, err := ledger.Open(ctx, gate, jobledger.OpeningPermit{ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Minute),
		BarrierDigest: scope.LaunchPlanDigest, Admission: jobledger.PolicyAdmission{Gate: gate}})
	if err != nil {
		t.Fatal(err)
	}
	if _, created, err := ledger.Reserve(ctx, ticket, jobledger.PolicyAdmission{Gate: opened}); err != nil || !created {
		t.Fatalf("Job reservation did not use the native ledger: %v", err)
	}
	if _, err := ledger.Resolve(ctx, ticket, jobledger.Physical{UID: job.UID, Kind: jobledger.PhysicalRun}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.RegisterPodAttempt(ctx, jobledger.PodAdmissionJob{Ticket: ticket, JobUID: job.UID, ActivationID: activation, ProfileDigest: scope.ProfileDigest},
		jobledger.PodAttemptCandidate{PodName: approval.Query.PodName, PodUID: approval.Query.PodUID, AdmissionUID: approval.Query.PodUID,
			ShapeDigest: scope.ProfileDigest, CreatorName: creator, CreatorUID: creatorUID}); err != nil {
		t.Fatal(err)
	}
	binding := workloaddelivery.Binding{Reference: workloaddelivery.Reference{Path: "iori-kv/data/ordinary-secret", Version: "1"},
		Kind: "secret", Key: "runtime-value", FileName: "binding-user_secret.json"}
	plan := effectreadback.WorkloadPlan{Scope: statusevidence.Scope{Address: address, AssignmentGeneration: 1, SpecRevision: 12,
		ProtectedTargetsDigest: approval.ProtectedTargetsDigest}, Target: store.FenceTarget{Kind: "jobs", TargetID: job.TargetID},
		ComponentID: scope.ComponentID, ProfileID: scope.ProfileID, ProfileDigest: scope.ProfileDigest, LaunchPlanDigest: scope.LaunchPlanDigest,
		ClusterID: scope.ClusterID, NamespaceUID: scope.NamespaceUID, ServiceAccountUID: scope.ServiceAccountUID, VaultAudience: "urn:iori:openbao",
		ACLDigest: approval.ACLDigest, Bindings: []statusevidence.Binding{{Kind: "secret", ID: "ise-0123456789abcdefg", Version: "1", Slot: "USER_SECRET"}},
		Render: []effectreadback.WorkloadRenderBinding{effectreadback.NewWorkloadRenderBinding("USER_SECRET", binding.Path, 1, binding.Key, binding.FileName)},
		DirectDelivery: &effectreadback.DirectDeliveryPlan{ConfigMap: "iori-delivery.plan", MaterialDigest: approval.Query.MaterialDigest,
			SubjectTokenAudience: "urn:iori:workload", FederationTokenAudience: "https://kaname.test"}}
	profile, err := effectreadback.EncodeProtectedJobProfile(scope.InstallationID, plan)
	if err != nil {
		t.Fatal(err)
	}
	const insert = `INSERT INTO iori_job_plan.approved_plans (installation_id,account_id,project_id,application_id,environment_id,
		owner_id,target_id,controller_id,assignment_generation,spec_revision,protected_targets_digest,component_id,run_key,
		definition_digest,snapshot_digest,change_digest,image_digest,manifest_digest,cluster_id,namespace_uid,job_name,pod_template,delivery_profile)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1,12,$9,$10,$11,$12,$13,$14,$15,$15,$16,$17,$18,$19,$20)`
	if _, err := admin.Exec(ctx, insert, scope.InstallationID, address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID,
		job.OwnerID, job.TargetID, job.ControllerID, approval.ProtectedTargetsDigest, scope.ComponentID, job.RunKey, job.DefinitionDigest,
		scope.ProfileDigest, job.ChangeDigest, image, scope.ClusterID, scope.NamespaceUID, job.Name, template, []byte(profile)); err != nil {
		t.Fatal(err)
	}
	return binding, opened
}

func nativeIssuanceFixture(t *testing.T) (*pgxpool.Pool, *jobledger.Postgres, *NativePostgres, *nativeReceiptFixtureWAL, *NativeReceiptReader) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminLogin, ledgerLogin = "iori_dl01_admin", "iori_job_native_ledger_fixture"
	const observerLogin = "iori_job_receipt_observer"
	parse := func(user, database string) *pgxpool.Config {
		t.Helper()
		cfg, err := pgxpool.ParseConfig(fmt.Sprintf("host=%s port=5432 user=%s dbname=%s sslmode=disable", socket, user, database))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	cluster, err := pgx.ConnectConfig(ctx, parse(adminLogin, "postgres").ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cluster.Close(context.Background()) })
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatal("requires the isolated Unix-socket PostgreSQL 18 fixture")
	}
	for _, query := range []string{`CREATE DATABASE iori`, `CREATE ROLE iori_job_ledger_runtime NOLOGIN`,
		`CREATE ROLE iori_job_native_ledger_fixture LOGIN IN ROLE iori_job_ledger_runtime`, `CREATE ROLE iori_job_plan_runtime NOLOGIN`,
		`CREATE ROLE iori_job_issuance_runtime NOLOGIN`, `CREATE ROLE iori_job_issuance_native_runtime NOLOGIN`,
		`CREATE ROLE iori_job_issuance LOGIN IN ROLE iori_job_issuance_native_runtime`, `CREATE ROLE iori_job_issuance_native_reader NOLOGIN`,
		`CREATE ROLE iori_job_issuance_reader LOGIN IN ROLE iori_job_issuance_native_reader`, `CREATE ROLE iori_job_outcome_read_runtime NOLOGIN`,
		`CREATE ROLE iori_job_outcome_reader LOGIN IN ROLE iori_job_outcome_read_runtime`, `CREATE ROLE ` + observerLogin + ` LOGIN`} {
		if _, err := cluster.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, query := range []string{`DROP DATABASE iori`, `DROP ROLE iori_job_issuance`, `DROP ROLE iori_job_issuance_native_runtime`,
			`DROP ROLE iori_job_issuance_reader`, `DROP ROLE iori_job_issuance_native_reader`, `DROP ROLE ` + observerLogin,
			`DROP ROLE iori_job_outcome_reader`, `DROP ROLE iori_job_outcome_read_runtime`,
			`DROP ROLE iori_job_issuance_runtime`, `DROP ROLE iori_job_plan_runtime`, `DROP ROLE iori_job_native_ledger_fixture`, `DROP ROLE iori_job_ledger_runtime`} {
			if _, err := cluster.Exec(context.Background(), query); err != nil {
				t.Error(err)
			}
		}
	})
	owner, err := pgxpool.NewWithConfig(ctx, parse(adminLogin, "iori"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owner.Close)
	for _, name := range []string{"20261205130000_job_ledger.sql", "20261205140000_job_outcomes.sql", "20261213020000_job_fence_dispatch.sql",
		"20261213030000_job_pod_attempts.sql", "20261207020000_job_plans.sql", "20261213010000_job_issuance.sql", "20261220080000_kind_job_native_issuance.sql",
		"20261220090000_kind_job_native_issuance_readback.sql", "20261220100000_kind_job_outcome_readback.sql"} {
		raw, err := os.ReadFile("../../deploy/postgresql/" + name)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err := owner.Exec(ctx, string(raw), pgx.QueryExecModeSimpleProtocol); err != nil {
				t.Fatalf("install %s: %v", name, err)
			}
		}
	}
	if _, err := owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system()
		TO iori_job_ledger_runtime, iori_job_issuance_native_runtime, iori_job_issuance_native_reader, iori_job_outcome_read_runtime`); err != nil {
		t.Fatal(err)
	}
	ledger, err := jobledger.OpenPodAdmissionPostgres(ctx, parse(ledgerLogin, "iori"), &issuanceFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ledger.Shutdown)
	observer, err := pgx.ConnectConfig(ctx, parse(observerLogin, "iori").ConnConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = observer.Close(context.Background()) })
	var observerRestricted bool
	if err := observer.QueryRow(ctx, `SELECT count(*) = 4 AND bool_and(NOT pg_catalog.has_schema_privilege(session_user, oid, 'USAGE'))
		FROM pg_catalog.pg_namespace WHERE nspname IN ('iori_job_ledger', 'iori_job_plan', 'iori_job_issuance', 'iori_job_issuance_native')`).Scan(&observerRestricted); err != nil || !observerRestricted {
		t.Fatalf("fixture observer must have no Job schema access: %v", err)
	}
	wal := &nativeReceiptFixtureWAL{observer: observer, now: time.Now()}
	writerConfig, readerConfig := parse(store.ContractJobReceiptWrite.Login(), "iori"), parse(store.ContractJobReceiptRead.Login(), "iori")
	writerConfig.MaxConns, readerConfig.MaxConns = 1, 1
	// Both SQL pools must open before any contract has been published.
	writer, err := OpenNativePostgres(ctx, writerConfig, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	reader, err := OpenNativeReceiptReader(ctx, readerConfig, wal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reader.Close)
	for _, contract := range []store.DatabaseContract{store.ContractJobReceiptWrite, store.ContractJobReceiptRead} {
		if grant, err := wal.publish(ctx, contract); err != nil || grant.DatabaseOID == 0 || grant.LoginOID == 0 {
			t.Fatalf("restricted observer could not publish %s: %+v, %v", contract, grant, err)
		}
	}
	return owner, ledger, writer, wal, reader
}
