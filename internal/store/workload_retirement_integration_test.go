// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const workloadRetirementMigrationVersion int64 = 20261205030000

func TestWorkloadRetirementStore(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_workload_retirement_runtime", "iori_workload_retirement_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_workload_retirement_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_workload_retirement_test`); err != nil {
			t.Errorf("remove workload retirement fixture database: %v", err)
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	seedDL01ReservationFixture(t, admin)
	migrateBeforeWorkloadRetirements(t, admin)
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_workload_retirement_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
		GRANT iori_runtime TO iori_workload_retirement_runtime`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_workload_retirement_runtime`); err != nil {
			t.Errorf("remove workload retirement fixture role: %v", err)
		}
	})
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	repo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	address := Address{"fixture-account", "legacy-project", "legacy-app", "workload-retirement-env"}
	neighbor := Address{address.AccountID, address.ProjectID, address.ApplicationID, "neighbor-env"}
	reservationFixtureExec(t, admin, `INSERT INTO iori.environments
		(account_id, project_id, application_id, environment_id, name, confirmed) VALUES
		('fixture-account', 'legacy-project', 'legacy-app', 'workload-retirement-env', 'workload-retirement-env', true),
		('fixture-account', 'legacy-project', 'legacy-app', 'neighbor-env', 'neighbor-env', true)`)
	withOld := json.RawMessage(`{"components":[{"componentId":"main","kind":"web"},{"componentId":"old","kind":"web"}]}`)
	withoutOld := json.RawMessage(`{"components":[{"componentId":"main","kind":"web"}]}`)
	writeRetirementFixtureHead(t, runtime, address, 1, withOld)
	writeRetirementFixtureHead(t, runtime, neighbor, 1, withOld)
	activateWorkloadRetirementFixture(t, repo, address)
	activateWorkloadRetirementFixture(t, repo, neighbor)
	first := acceptLegacyWorkloadStatus(t, repo, legacyWorkloadStatus(address, 1, 1))
	other := acceptLegacyWorkloadStatus(t, repo, legacyWorkloadStatus(neighbor, 1, 1))

	var legacyReport StatusRequest
	var legacyReceipt *Receipt
	for index, declaration := range []json.RawMessage{withoutOld, withOld, withoutOld} {
		revision := int64(index + 2)
		writeRetirementFixtureHead(t, runtime, address, revision, declaration)
		legacyReport = legacyWorkloadStatus(address, revision, revision)
		legacyReceipt = acceptLegacyWorkloadStatus(t, repo, legacyReport)
	}
	assertWorkloadStatusCompleteness(t, admin, address, []bool{true, true, true, true})

	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("upgrade database with complete legacy statuses: %v", err)
	}
	oldAt2 := WorkloadRetirement{ComponentID: "old", ComponentKind: "web", RemovedAtRevision: 2}
	oldAt4 := WorkloadRetirement{ComponentID: "old", ComponentKind: "web", RemovedAtRevision: 4}
	assertWorkloadStatusCompleteness(t, admin, address, []bool{true, false, false, false})
	assertWorkloadRetirementStatus(t, repo, address, legacyReceipt, first, false, []WorkloadRetirement{oldAt2, oldAt4})
	assertWorkloadRetirementStatus(t, repo, neighbor, other, other, true, nil)
	if replay, err := repo.FindStatusReceipt(ctx, legacyReport); err != nil || replay == nil ||
		replay.ID != legacyReceipt.ID || replay.Result != ResultAccepted || !replay.CommittedAt.Equal(legacyReceipt.CommittedAt) {
		t.Fatalf("upgrade changed the legacy receipt: got %+v (%v), want %+v", replay, err, legacyReceipt)
	}

	// AcceptStatus still uses the previous binary's SQL signature and asks
	// for a complete report. The database must independently deny promotion.
	oldWriterReport := legacyWorkloadStatus(address, 4, 5)
	partial := acceptLegacyWorkloadStatus(t, repo, oldWriterReport)
	assertWorkloadRetirementStatus(t, repo, address, partial, first, false, []WorkloadRetirement{oldAt2, oldAt4})
	if replay := acceptLegacyWorkloadStatus(t, repo, oldWriterReport); replay.ID != partial.ID || !replay.CommittedAt.Equal(partial.CommittedAt) {
		t.Fatalf("legacy report replay changed receipt: got %+v, want %+v", replay, partial)
	}
	assertWorkloadStatusCompleteness(t, admin, address, []bool{true, false, false, false, false})
	other = acceptLegacyWorkloadStatus(t, repo, legacyWorkloadStatus(neighbor, 1, 2))

	// The legacy spec writer also knows nothing about retirement rows.
	writeRetirementFixtureHead(t, runtime, address, 5, withOld)
	readded := acceptLegacyWorkloadStatus(t, repo, legacyWorkloadStatus(address, 5, 6))
	assertWorkloadRetirementStatus(t, repo, address, readded, first, false, []WorkloadRetirement{oldAt2, oldAt4})
	writeRetirementFixtureHead(t, runtime, address, 6, withoutOld)
	removedAgain := acceptLegacyWorkloadStatus(t, repo, legacyWorkloadStatus(address, 6, 7))
	oldAt6 := WorkloadRetirement{ComponentID: "old", ComponentKind: "web", RemovedAtRevision: 6}
	assertWorkloadRetirementStatus(t, repo, address, removedAgain, first, false, []WorkloadRetirement{oldAt2, oldAt4, oldAt6})
	assertWorkloadRetirementStatus(t, repo, neighbor, other, other, true, nil)

	replaceWorkloadRetirementComponent(t, repo, address, 6, "worker", nil)
	replaceWorkloadRetirementComponent(t, repo, address, 7, "web", nil)
	retypedReport := legacyWorkloadStatus(address, 8, 8)
	retyped := acceptLegacyWorkloadStatus(t, repo, retypedReport)
	workerAt8 := WorkloadRetirement{ComponentID: "old", ComponentKind: "worker", RemovedAtRevision: 8}
	assertWorkloadRetirementStatus(t, repo, address, retyped, first, false, []WorkloadRetirement{oldAt2, oldAt4, oldAt6, workerAt8})

	t.Run("settlement_is_atomic_with_exact_status", func(t *testing.T) {
		const route = "fixture-route"
		replaceWorkloadRetirementComponent(t, repo, address, 8, "web", &ioriv1.ExternalRef{Id: route, Version: "v1"})
		state, err := repo.ReadAssignment(t.Context(), address)
		if err != nil || state.Active == nil || len(state.WorkloadRetirements) != 4 {
			t.Fatalf("read exact assignment and open episodes: %+v (%v)", state, err)
		}
		report := legacyWorkloadStatus(address, 9, 9)
		report.ProtectedTargetsDigest = state.Active.TargetsDigest
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("covered retained placements")))
		for _, episode := range state.WorkloadRetirements {
			report.WorkloadRetirements = append(report.WorkloadRetirements, StatusWorkloadRetirementEvidence{
				ComponentID: episode.ComponentID, ComponentKind: episode.ComponentKind, RemovedAtRevision: episode.RemovedAtRevision,
				SnapshotID: fmt.Sprintf("snapshot-%d", episode.RemovedAtRevision), CoverageDigest: digest, MeasuredAt: report.ObservedAt,
			})
		}
		for _, tc := range []struct {
			name   string
			change func(*StatusRequest)
			err    error
		}{
			{"wrong current revision", func(r *StatusRequest) { r.Revision-- }, ErrStatusEvidenceInvalid},
			{"wrong active generation", func(r *StatusRequest) { r.Generation++ }, ErrNotFound},
			{"wrong protected target digest", func(r *StatusRequest) { r.ProtectedTargetsDigest = digest }, ErrStatusEvidenceInvalid},
			{"wrong component kind", func(r *StatusRequest) { r.WorkloadRetirements[1].ComponentKind = "worker" }, ErrStatusEvidenceInvalid},
			{"wrong removal revision", func(r *StatusRequest) { r.WorkloadRetirements[1].RemovedAtRevision-- }, ErrStatusEvidenceInvalid},
			{"duplicate episode", func(r *StatusRequest) { r.WorkloadRetirements[1] = r.WorkloadRetirements[0] }, ErrStatusEvidenceInvalid},
			{"invalid coverage digest", func(r *StatusRequest) { r.WorkloadRetirements[1].CoverageDigest = "" }, ErrStatusEvidenceInvalid},
			{"measurement predates report", func(r *StatusRequest) {
				r.WorkloadRetirements[1].MeasuredAt = r.ObservedAt.Add(-time.Millisecond)
			}, ErrStatusEvidenceInvalid},
			{"measurement past report window", func(r *StatusRequest) {
				r.WorkloadRetirements[1].MeasuredAt = r.ObservedAt.Add(5*time.Second + time.Millisecond)
			}, ErrStatusEvidenceInvalid},
			{"measurement past receiver window", func(r *StatusRequest) {
				r.ObservedAt = r.ObservedAt.Add(3 * time.Second)
				for i := range r.WorkloadRetirements {
					r.WorkloadRetirements[i].MeasuredAt = r.ObservedAt
				}
				r.WorkloadRetirements[1].MeasuredAt = r.ObservedAt.Add(4 * time.Second)
			}, ErrStatusEvidenceInvalid},
			{"observation append fails", func(r *StatusRequest) { r.ObservedAt = retypedReport.ObservedAt }, ErrObservationOutOfOrder},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rejected := report
				rejected.WorkloadRetirements = slices.Clone(report.WorkloadRetirements)
				tc.change(&rejected)
				if receipt, err := repo.AcceptStatus(t.Context(), rejected); receipt != nil || !errors.Is(err, tc.err) {
					t.Fatalf("want %v, got %+v (%v)", tc.err, receipt, err)
				}
				if replay, err := repo.FindStatusReceipt(t.Context(), report); replay != nil || err != nil {
					t.Fatalf("rejected report wrote a receipt: %+v (%v)", replay, err)
				}
				after, err := repo.ReadAssignment(t.Context(), address)
				if err != nil || !slices.Equal(after.WorkloadRetirements, state.WorkloadRetirements) {
					t.Fatalf("rejected report changed episodes: %+v (%v)", after.WorkloadRetirements, err)
				}
			})
		}

		// A legacy receipt already used the same observation sequence and hash.
		// Its replay must return that existing receipt without storing new proof.
		replayReport := retypedReport
		replayReport.ProtectedTargetsDigest = report.ProtectedTargetsDigest
		replayReport.WorkloadRetirements = report.WorkloadRetirements
		replay := acceptLegacyWorkloadStatus(t, repo, replayReport)
		if !replay.CommittedAt.Equal(retyped.CommittedAt) {
			t.Fatalf("replay changed original receipt: %+v, want %+v", replay, retyped)
		}
		before, err := repo.ReadAssignment(t.Context(), address)
		if err != nil || !slices.Equal(before.WorkloadRetirements, state.WorkloadRetirements) {
			t.Fatalf("legacy receipt replay changed episodes: %+v (%v)", before.WorkloadRetirements, err)
		}

		receipt := acceptLegacyWorkloadStatus(t, repo, report)
		assertWorkloadRetirementStatus(t, repo, address, receipt, first, false, nil)
		var legacyCount int
		err = repo.protected(t.Context(), address, pgx.ReadCommitted, pgx.ReadOnly, func(tx pgx.Tx) (bool, error) {
			err := tx.QueryRow(t.Context(), `SELECT count(*) FROM iori.workload_retirements
				WHERE (account_id, project_id, application_id, environment_id) = ($1,$2,$3,$4)`, address.args()...).Scan(&legacyCount)
			return true, err
		})
		if err != nil || legacyCount != 0 {
			t.Fatalf("legacy reader must only see open episodes: count=%d (%v)", legacyCount, err)
		}
		for _, evidence := range report.WorkloadRetirements {
			var operation, snapshot, digest string
			var measured time.Time
			err := admin.QueryRow(t.Context(), `SELECT o.operation_id, w.settled_snapshot_id,
				w.settled_coverage_digest, w.settled_measured_at
				FROM iori.workload_retirements AS w
				JOIN iori.status_observations AS o USING (account_id, project_id, application_id, environment_id)
				WHERE (w.account_id, w.project_id, w.application_id, w.environment_id) = ($1,$2,$3,$4)
				AND (w.component_id, w.component_kind, w.removed_at_revision) = ($5,$6,$7)
				AND (w.settled_generation, w.settled_sequence, w.settled_at_revision) = (o.generation, o.sequence, o.revision)`,
				append(address.args(), evidence.ComponentID, evidence.ComponentKind, evidence.RemovedAtRevision)...).
				Scan(&operation, &snapshot, &digest, &measured)
			if err != nil || operation != receipt.ID || snapshot != evidence.SnapshotID || digest != evidence.CoverageDigest ||
				!measured.Equal(evidence.MeasuredAt) {
				t.Fatalf("incorrect proof provenance for %+v: %q %q %q %s (%v)", evidence, operation, snapshot, digest, measured, err)
			}
		}
		if replay := acceptLegacyWorkloadStatus(t, repo, report); !replay.CommittedAt.Equal(receipt.CommittedAt) {
			t.Fatalf("settlement replay changed original receipt: %+v, want %+v", replay, receipt)
		}

		next := legacyWorkloadStatus(address, 9, 10)
		next.ProtectedTargetsDigest = report.ProtectedTargetsDigest
		next.Routes = []StatusRouteEvidence{{RouteID: route, RouteVersion: "v1", SnapshotID: "route-ready",
			MeasuredAt: next.ObservedAt, ActiveDestinationCount: 1, ServingRevisions: []int64{next.Revision}}}
		closed := report.WorkloadRetirements[0]
		closed.SnapshotID, closed.MeasuredAt = "new-snapshot-for-closed-episode", next.ObservedAt
		next.WorkloadRetirements = []StatusWorkloadRetirementEvidence{closed}
		if receipt, err := repo.AcceptStatus(t.Context(), next); receipt != nil || !errors.Is(err, ErrStatusEvidenceInvalid) {
			t.Fatalf("new report replaced existing settlement: %+v (%v)", receipt, err)
		}
		next.WorkloadRetirements = nil
		ready := acceptLegacyWorkloadStatus(t, repo, next)
		assertWorkloadRetirementStatus(t, repo, address, ready, ready, true, nil)
		assertWorkloadRetirementStatus(t, repo, neighbor, other, other, true, nil)

		_, err = admin.Exec(t.Context(), `UPDATE iori.workload_retirements SET settled_sequence = 100
			WHERE (account_id, project_id, application_id, environment_id) = ($1,$2,$3,$4)`, address.args()...)
		assertReservationSQLState(t, err, "23503")
		assertReservationSQLState(t, Rollback(t.Context(), admin), "0A000")
	})

	t.Run("stale_report_cannot_settle", func(t *testing.T) {
		writeRetirementFixtureHead(t, runtime, neighbor, 2, withoutOld)
		// Age the existing fixture observations and activation boundary so the
		// report is after activation and in sequence but stale on receipt.
		for _, query := range []string{
			`UPDATE iori.status_observations SET observed_at = observed_at - interval '10 minutes'
				WHERE (account_id, project_id, application_id, environment_id) = ($1,$2,$3,$4)`,
			`UPDATE iori.assignment_activations SET activated_boundary = activated_boundary - interval '10 minutes'
				WHERE (account_id, project_id, application_id, environment_id) = ($1,$2,$3,$4)`,
		} {
			if _, err := admin.Exec(t.Context(), query, neighbor.args()...); err != nil {
				t.Fatal(err)
			}
		}
		report := legacyWorkloadStatus(neighbor, 2, 3)
		report.ObservedAt = report.ObservedAt.Add(-121 * time.Second)
		report.ProtectedTargetsDigest = assignmentFixtureRequest(neighbor, "retirement-controller", "unused-key", 0).TargetsDigest
		report.WorkloadRetirements = []StatusWorkloadRetirementEvidence{{
			ComponentID: "old", ComponentKind: "web", RemovedAtRevision: 2, SnapshotID: "stale-snapshot",
			CoverageDigest: report.ProtectedTargetsDigest, MeasuredAt: report.ObservedAt,
		}}
		if receipt, err := repo.AcceptStatus(t.Context(), report); receipt != nil || !errors.Is(err, ErrStatusEvidenceInvalid) {
			t.Fatalf("stale evidence settled an episode: %+v (%v)", receipt, err)
		}
		after, err := repo.ReadAssignment(t.Context(), neighbor)
		if err != nil || !slices.Equal(after.WorkloadRetirements, []WorkloadRetirement{oldAt2}) {
			t.Fatalf("stale evidence changed the open ledger: %+v (%v)", after.WorkloadRetirements, err)
		}
	})
}

func replaceWorkloadRetirementComponent(t *testing.T, repo *Store, address Address, base int64, kind string, route *ioriv1.ExternalRef) {
	t.Helper()
	const image = "registry.example/fixture@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	web := func(id string) *ioriv1.ComponentSpec {
		return &ioriv1.ComponentSpec{ComponentId: id, Kind: "web", Image: image, ContainerPort: proto.Int32(8080),
			ReadinessProbe: &ioriv1.Probe{Port: 8080, Path: "/ready"}}
	}
	component := &ioriv1.ComponentSpec{ComponentId: "old", Kind: "worker", Image: image}
	if kind == "web" {
		component = web("old")
	}
	main := web("main")
	main.Route = route
	normalized, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1",
		Components: []*ioriv1.ComponentSpec{main, component}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("replace-workload-kind-%d", base+1)
	hash := sha256.Sum256(normalized.JSON)
	receipt, err := repo.Replace(t.Context(), ReplaceRequest{
		Address: address, ExpectedPlatforms: []string{"linux/amd64"}, SubjectID: "fixture-user", SubjectKind: "user",
		ClientID: "fixture-client", Key: key, OperationID: "operation-" + key, RequestID: "request-" + key,
	}, func(*Snapshot, *Receipt) (Decision, error) {
		return Decision{ExpectedRevision: base, RequestHash: hash[:], RuleVersion: spec.Version3,
			Snapshot: &Snapshot{NormalizationVersion: spec.Version3, Digest: normalized.Digest, Spec: normalized.JSON,
				ComponentFingerprints: normalized.ComponentFingerprints}}, nil
	})
	if err != nil || receipt == nil || receipt.Revision != base+1 || receipt.Result != ResultSaved {
		t.Fatalf("replace component old with %s at revision %d: %+v (%v)", kind, base+1, receipt, err)
	}
}

func migrateBeforeWorkloadRetirements(t *testing.T, admin *pgxpool.Pool) {
	t.Helper()
	ctx := t.Context()
	err := pgx.BeginTxFunc(ctx, admin, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		for _, m := range migrations[1:] {
			if m.version >= workloadRetirementMigrationVersion {
				break
			}
			if err := m.run(ctx, tx, false); err != nil {
				return err
			}
			checksum := sha256.Sum256([]byte(m.sql))
			if _, err := tx.Exec(ctx, `INSERT INTO iori.schema_migrations (version, checksum) VALUES ($1, $2)`, m.version, checksum[:]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func activateWorkloadRetirementFixture(t *testing.T, repo *Store, address Address) {
	t.Helper()
	assignment := assignmentFixtureRequest(address, "retirement-controller", "assign-"+address.EnvironmentID, 0)
	assignment.ExpectedRevision = 1
	pending, err := repo.RequestAssignment(t.Context(), assignment)
	if err != nil {
		t.Fatal(err)
	}
	barrier := barrierFixtureRequest(assignment, pending)
	barrier.ExpectedRevision = 1
	for index := range barrier.Evidence {
		barrier.Evidence[index].Issuer = "fixture-issuer-" + address.EnvironmentID
	}
	if _, err := repo.ActivateAssignment(t.Context(), barrier); err != nil {
		t.Fatal(err)
	}
}

func legacyWorkloadStatus(address Address, revision, sequence int64) StatusRequest {
	key := fmt.Sprintf("status-%s-%d", address.EnvironmentID, sequence)
	digest := sha256.Sum256([]byte(key))
	return StatusRequest{
		Receipt: Receipt{Address: address, ID: "operation-" + key, Key: key, SubjectID: "service_account:retirement-controller",
			ClientID: "fixture-client", RequestHash: digest[:], RuleVersion: 1},
		ControllerSubjectID: "retirement-controller", RequestID: "request-" + key,
		Generation: 1, Revision: revision, Sequence: sequence,
		ObservedAt: time.Now().UTC().Truncate(time.Millisecond).Add(time.Duration(sequence) * time.Millisecond),
		View:       json.RawMessage(`{}`), Complete: true,
	}
}

func acceptLegacyWorkloadStatus(t *testing.T, repo *Store, report StatusRequest) *Receipt {
	t.Helper()
	receipt, err := repo.AcceptStatus(t.Context(), report)
	if err != nil || receipt == nil || receipt.ID != report.Receipt.ID || receipt.Result != ResultAccepted ||
		receipt.Revision != report.Revision || receipt.StatusSequence != report.Sequence {
		t.Fatalf("accept legacy status for %s, revision %d sequence %d: %+v (%v)", report.Receipt.Address.EnvironmentID,
			report.Revision, report.Sequence, receipt, err)
	}
	return receipt
}

func assertWorkloadStatusCompleteness(t *testing.T, admin *pgxpool.Pool, address Address, want []bool) {
	t.Helper()
	var flags []bool
	err := admin.QueryRow(t.Context(), `SELECT array_agg(complete ORDER BY generation, sequence)
		FROM iori.status_observations WHERE (account_id, project_id, application_id, environment_id) = ($1,$2,$3,$4)`,
		address.args()...).Scan(&flags)
	if err != nil || !slices.Equal(flags, want) {
		t.Fatalf("want completeness %v for %s, got %v (%v)", want, address.EnvironmentID, flags, err)
	}
}

func assertWorkloadRetirementStatus(t *testing.T, repo *Store, address Address, latest, verified *Receipt, complete bool, want []WorkloadRetirement) {
	t.Helper()
	state, err := repo.ReadRevisionStatus(t.Context(), address, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if state.Target == nil || state.Target.Revision != latest.Revision || state.Last == nil || state.Last.OperationID != latest.ID ||
		state.Last.Complete != complete || state.LastVerified == nil || state.LastVerified.OperationID != verified.ID ||
		!state.LastVerified.Complete || state.Assignment.MoreWorkloadRetirements || !slices.Equal(state.Assignment.WorkloadRetirements, want) {
		t.Fatalf("wrong revision status for %s: want latest=%s (complete=%v), verified=%s and retirements=%+v, got target=%+v, latest=%+v, verified=%+v, retirements=%+v, more=%v",
			address.EnvironmentID, latest.ID, complete, verified.ID, want, state.Target, state.Last, state.LastVerified,
			state.Assignment.WorkloadRetirements, state.Assignment.MoreWorkloadRetirements)
	}
}
