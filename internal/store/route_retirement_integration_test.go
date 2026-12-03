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

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRouteRetirementStore(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_retirement_runtime", "iori_retirement_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_retirement_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_retirement_test`); err != nil {
			t.Errorf("remove retirement fixture database: %v", err)
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	seedDL01ReservationFixture(t, admin)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_retirement_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
		GRANT iori_runtime TO iori_retirement_runtime`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_retirement_runtime`); err != nil {
			t.Errorf("remove retirement fixture role: %v", err)
		}
	})
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	repo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.CheckRuntime(ctx); err != nil {
		t.Fatal(err)
	}

	down := func(t *testing.T) error {
		t.Helper()
		tx, err := admin.Begin(t.Context())
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(t.Context()) }()
		migration := migration{20261128070000, routeRetirementSQL}
		if err := migration.run(t.Context(), tx, true); err != nil {
			return err
		}
		if _, err := tx.Exec(t.Context(), `DELETE FROM iori.schema_migrations WHERE version = $1`, migration.version); err != nil {
			return err
		}
		return tx.Commit(t.Context())
	}
	if err := down(t); err != nil {
		t.Fatalf("roll back clean migration: %v", err)
	}
	assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.audit_events WHERE operation_id = 'legacy-operation'`)
	legacy := Address{"fixture-account", "legacy-project", "legacy-app", "legacy-environment"}
	a, a2, z := retirementRef{"A", "1"}, retirementRef{"A", "2"}, retirementRef{"Z", "1"}
	reservationFixtureExec(t, admin, `UPDATE iori.spec_revisions
		SET spec = '{"components":[{"route":{"id":"Z","version":"1"}},{"route":{"id":"A","version":"1"}}]}'
		WHERE environment_id = 'legacy-environment';
		INSERT INTO iori.spec_heads (account_id, project_id, application_id, environment_id, revision)
		VALUES ('fixture-account','legacy-project','legacy-app','legacy-environment',1)`)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("upgrade route-bearing legacy head: %v", err)
	}
	assertReservationSQLState(t, down(t), "0A000")

	check := func(t *testing.T, address Address, revision int64, want ...RouteRetirement) {
		t.Helper()
		state, err := repo.ReadAssignment(t.Context(), address)
		if err != nil || state.Current == nil || state.Current.Revision != revision || !slices.Equal(state.RouteRetirements, want) {
			t.Fatalf("want revision %d and retirements %+v, got %+v (%v)", revision, want, state, err)
		}
	}
	t.Run("exact_episodes_from_previous_writer", func(t *testing.T) {
		check(t, legacy, 1)
		version2 := retirementFixtureSpec(t, a2)
		writeRetirementFixtureHead(t, runtime, legacy, 2, version2)
		check(t, legacy, 2, RouteRetirement{"A", "1", 2}, RouteRetirement{"Z", "1", 2})
		receipt, err := replaceRetirementFixture(t, repo, legacy, 2, "no-op", version2)
		if err != nil || receipt == nil || receipt.Revision != 2 || receipt.Result != ResultAlreadyCurrent {
			t.Fatalf("want unchanged spec revision 2, got %+v (%v)", receipt, err)
		}
		check(t, legacy, 2, RouteRetirement{"A", "1", 2}, RouteRetirement{"Z", "1", 2})
		writeRetirementFixtureHead(t, runtime, legacy, 3, retirementFixtureSpec(t, a, a2))
		check(t, legacy, 3, RouteRetirement{"Z", "1", 2})
		writeRetirementFixtureHead(t, runtime, legacy, 4, retirementFixtureSpec(t, a2, z))
		check(t, legacy, 4, RouteRetirement{"A", "1", 4})
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.route_retirements
			WHERE environment_id = 'legacy-environment' AND route_id = 'A' AND route_version = '1'
				AND removed_at_revision = 2 AND restored_at_revision = 3`)
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.route_retirements
			WHERE environment_id = 'legacy-environment' AND route_id = 'Z'
				AND removed_at_revision = 2 AND restored_at_revision = 4`)
		writeRetirementFixtureHead(t, runtime, legacy, 5, retirementFixtureSpec(t))
		assertReservationSQLState(t, down(t), "0A000")
	})

	t.Run("cap_checks_net_result_and_rolls_back_receipt", func(t *testing.T) {
		reservationFixtureExec(t, admin, `INSERT INTO iori.environments
			(account_id, project_id, application_id, environment_id, name, confirmed)
			VALUES ('fixture-account','legacy-project','legacy-app','route-quota-env','route-quota-env',true)`)
		target := Address{legacy.AccountID, legacy.ProjectID, legacy.ApplicationID, "route-quota-env"}
		for group := range 4 {
			var refs []retirementRef
			for i := range MaxRouteRetirements / 4 {
				refs = append(refs, retirementRef{fmt.Sprintf("route-%03d", group*(MaxRouteRetirements/4)+i), "1"})
			}
			writeRetirementFixtureHead(t, runtime, target, int64(group+1), retirementFixtureSpec(t, refs...))
		}
		writeRetirementFixtureHead(t, runtime, target, 5, retirementFixtureSpec(t, z))
		const key = "quota-retry"
		receipt, err := replaceRetirementFixture(t, repo, target, 5, key, retirementFixtureSpec(t))
		if receipt != nil || !errors.Is(err, ErrRouteRetirementLimit) {
			t.Fatalf("expected typed quota error, got %+v (%v)", receipt, err)
		}
		assertReservationCount(t, admin, 5, `SELECT count(*) FROM iori.spec_revisions WHERE environment_id = 'route-quota-env'`)
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.operation_receipts WHERE environment_id = 'route-quota-env'`)
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.audit_events WHERE environment_id = 'route-quota-env'`)
		first := retirementRef{"route-000", "1"}
		receipt, err = replaceRetirementFixture(t, repo, target, 5, key, retirementFixtureSpec(t, first))
		if err != nil || receipt == nil || receipt.Revision != 6 || receipt.Result != ResultSaved {
			t.Fatalf("same key should succeed at the net limit, got %+v (%v)", receipt, err)
		}
		state, err := repo.ReadAssignment(t.Context(), target)
		if err != nil || state.Current == nil || state.Current.Revision != 6 || len(state.RouteRetirements) != MaxRouteRetirements ||
			state.RouteRetirements[0] != (RouteRetirement{"Z", "1", 6}) {
			t.Fatalf("quota result has inconsistent head or retirements: %+v (%v)", state, err)
		}
		assertReservationCount(t, admin, 1, `SELECT count(*) FROM iori.route_retirements
			WHERE environment_id = 'route-quota-env' AND route_id = 'route-000' AND restored_at_revision = 6`)
	})

	t.Run("runtime_has_scoped_reads_and_no_direct_ledger_mutation", func(t *testing.T) {
		assertReservationCount(t, runtime, 0, `SELECT count(*) FROM iori.route_retirements`)
		_, err := runtime.Exec(t.Context(), `UPDATE iori.route_retirements SET restored_at_revision = 3`)
		assertReservationSQLState(t, err, "42501")
		_, err = runtime.Exec(t.Context(), `SELECT iori.track_route_retirements()`)
		assertReservationSQLState(t, err, "42501")

		for _, scope := range []Address{
			{AccountID: legacy.AccountID, ProjectID: "other-project"},
			{AccountID: "other-account", ProjectID: legacy.ProjectID},
		} {
			tx, err := runtime.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(t.Context()) }()
			if _, err := tx.Exec(t.Context(), `SELECT set_config('iori.account_id',$1,true), set_config('iori.project_id',$2,true)`,
				scope.AccountID, scope.ProjectID); err != nil {
				t.Fatal(err)
			}
			tag, err := tx.Exec(t.Context(), `UPDATE iori.spec_heads SET revision = 7 WHERE environment_id = 'route-quota-env'`)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("foreign update reached the head or quota: %v (%v)", tag, err)
			}
			var visible int
			if err := tx.QueryRow(t.Context(), `SELECT count(*) FROM iori.route_retirements`).Scan(&visible); err != nil || visible != 0 {
				t.Fatalf("foreign ledger visible: %d rows (%v)", visible, err)
			}
		}
	})
}

type retirementRef struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

func retirementFixtureSpec(t *testing.T, refs ...retirementRef) json.RawMessage {
	t.Helper()
	type component struct {
		Route retirementRef `json:"route"`
	}
	components := make([]component, 0, len(refs))
	for _, ref := range refs {
		components = append(components, component{Route: ref})
	}
	spec, err := json.Marshal(struct {
		Components []component `json:"components"`
	}{components})
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// writeRetirementFixtureHead uses the previous writer's SQL order with no ledger statements.
func writeRetirementFixtureHead(t *testing.T, runtime *pgxpool.Pool, address Address, revision int64, spec json.RawMessage) {
	t.Helper()
	ctx := t.Context()
	tx, err := runtime.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('iori.account_id',$1,true), set_config('iori.project_id',$2,true)`,
		address.AccountID, address.ProjectID); err != nil {
		t.Fatal(err)
	}
	var confirmed bool
	if err := tx.QueryRow(ctx, `SELECT confirmed FROM iori.lock_environment($1,$2,$3,$4)`, address.args()...).Scan(&confirmed); err != nil || !confirmed {
		t.Fatalf("lock previous writer environment: confirmed=%v (%v)", confirmed, err)
	}
	const insert = `INSERT INTO iori.spec_revisions
		(account_id, project_id, application_id, environment_id, revision, normalization_version, created_at, digest, spec, component_fingerprints)
		VALUES ($1,$2,$3,$4,$5,1,now(),$6,$7,'{}')`
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(spec))
	if _, err := tx.Exec(ctx, insert, append(address.args(), revision, digest, spec)...); err != nil {
		t.Fatal(err)
	}
	const advance = `INSERT INTO iori.spec_heads AS h (account_id, project_id, application_id, environment_id, revision)
		VALUES ($1,$2,$3,$4,$5) ON CONFLICT (account_id, project_id, application_id, environment_id)
		DO UPDATE SET revision = EXCLUDED.revision WHERE h.revision = $6`
	tag, err := tx.Exec(ctx, advance, append(address.args(), revision, revision-1)...)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("advance prior writer's head: %v (%v)", tag, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func replaceRetirementFixture(t *testing.T, repo *Store, address Address, revision int64, key string, spec json.RawMessage) (*Receipt, error) {
	t.Helper()
	digest := sha256.Sum256(spec)
	return repo.Replace(t.Context(), ReplaceRequest{
		Address: address, ExpectedPlatforms: []string{"linux/amd64"}, SubjectID: "fixture-user", SubjectKind: "user",
		ClientID: "fixture-client", Key: key, OperationID: "operation-" + key, RequestID: "request-" + key,
	}, func(*Snapshot, *Receipt) (Decision, error) {
		return Decision{
			ExpectedRevision: revision, RequestHash: digest[:], RuleVersion: 1,
			Snapshot: &Snapshot{NormalizationVersion: 1, Digest: fmt.Sprintf("sha256:%x", digest), Spec: spec, ComponentFingerprints: map[string]string{}},
		}, nil
	})
}
