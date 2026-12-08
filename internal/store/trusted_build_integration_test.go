// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestStoreTrustedBuildPolicy(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_trusted_build_runtime", "iori_trusted_build_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_trusted_build_test`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP DATABASE iori_trusted_build_test`); err != nil {
			t.Errorf("remove trusted-build fixture database: %v", err)
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	seedDL01ReservationFixture(t, admin)
	migrateFixtureBefore(t, admin, trustedBuildTransitionsVersion)
	reservationFixtureExec(t, admin, `INSERT INTO iori.environments
		(account_id, project_id, application_id, environment_id, name, confirmed, trusted_build_policy_id, trusted_build_policy_revision)
		VALUES ('fixture-account', 'legacy-project', 'legacy-app', 'legacy-trusted-build', 'legacy-trusted-build', true, 'trusted', 'p1')`)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_trusted_build_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
		GRANT iori_runtime TO iori_trusted_build_runtime`)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := cluster.Exec(cleanup, `DROP ROLE iori_trusted_build_runtime`); err != nil {
			t.Errorf("remove trusted-build fixture role: %v", err)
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
	const protectedEnv = "protected-environment"
	reservationFixtureExec(t, admin, `INSERT INTO iori.environments
		(account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ('fixture-account', 'legacy-project', 'legacy-app', 'protected-environment', 'protected-environment', true)`)
	target := Address{"fixture-account", "legacy-project", "legacy-app", protectedEnv}
	readPolicy := func(t *testing.T, want TrustedBuildPolicy, generation int64) {
		t.Helper()
		env, err := repo.GetEnvironment(t.Context(), protectedEnv)
		if err != nil || env.Address != target || env.TrustedBuild != want || env.TrustedBuildGeneration != generation {
			t.Fatalf("locate exact Environment policy: got %+v (%v), want %+v generation %d", env, err, want, generation)
		}
		env, _, err = repo.ReadEnvironment(t.Context(), target)
		if err != nil || env.TrustedBuild != want || env.TrustedBuildGeneration != generation {
			t.Fatalf("read scoped Environment policy: got %+v (%v), want %+v generation %d", env, err, want, generation)
		}
	}
	readPolicy(t, TrustedBuildPolicy{}, 0)
	p1 := TrustedBuildPolicy{ID: "trusted", Revision: "p1"}
	p2 := TrustedBuildPolicy{ID: "trusted", Revision: "p2"}
	const bindPolicy = `UPDATE iori.environments SET trusted_build_policy_id = $5, trusted_build_policy_revision = $6
		WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)`
	if _, err := runtime.Exec(ctx, bindPolicy, append(target.args(), p1.ID, p1.Revision)...); !trustedBuildDatabaseError(err, "42501", "") {
		t.Fatalf("restricted runtime changed the catalog policy: %v", err)
	}
	setPolicy := func(t *testing.T, policy TrustedBuildPolicy, generation int64) {
		t.Helper()
		// Emulate a catalogue change made before the transition migration. This
		// suite exercises declaration evidence across previously deployed epochs.
		const legacyPolicy = `UPDATE iori.environments SET trusted_build_policy_id = $5, trusted_build_policy_revision = $6,
			trusted_build_generation = $7 WHERE (account_id, project_id, application_id, environment_id) = ($1, $2, $3, $4)`
		if err := pgx.BeginFunc(t.Context(), admin, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `ALTER TABLE iori.environments DISABLE TRIGGER advance_trusted_build_generation`); err != nil {
				return err
			}
			if _, err := tx.Exec(t.Context(), legacyPolicy, append(target.args(), policy.ID, policy.Revision, generation)...); err != nil {
				return err
			}
			_, err := tx.Exec(t.Context(), `ALTER TABLE iori.environments ENABLE TRIGGER advance_trusted_build_generation`)
			return err
		}); err != nil {
			t.Fatalf("seed legacy Environment policy: %v", err)
		}
		readPolicy(t, policy, generation)
	}
	snapshot := &Snapshot{NormalizationVersion: 1, Digest: "sha256:" + strings.Repeat("a", 64),
		Spec: []byte(`{"components":[]}`), ComponentFingerprints: map[string]string{}}
	request := func(key string, policy TrustedBuildPolicy, generation int64) ReplaceRequest {
		return ReplaceRequest{Address: target, SubjectID: "fixture-user", SubjectKind: "user", ClientID: "fixture-client",
			Key: key, OperationID: "operation-" + key, RequestID: "request-" + key, OwnerAccountID: target.AccountID,
			ExpectedPlatforms: []string{"linux/amd64"}, ExpectedTrustedBuild: policy, ExpectedTrustedBuildGeneration: generation}
	}
	decision := func(base int64, until time.Time) Decision {
		hash := sha256.Sum256(snapshot.Spec)
		return Decision{ExpectedRevision: base, Snapshot: snapshot, RequestHash: hash[:], RuleVersion: 1, TrustedBuildUsableUntil: until}
	}
	replace := func(t *testing.T, key string, base int64, policy TrustedBuildPolicy, generation int64, until time.Time) (*Receipt, error) {
		t.Helper()
		return repo.Replace(t.Context(), request(key, policy, generation), func(_ *Snapshot, old *Receipt) (Decision, error) {
			if old != nil {
				t.Fatal("unexpected existing receipt")
			}
			return decision(base, until), nil
		})
	}
	setPolicy(t, p1, 1)
	setPolicy(t, p1, 1)
	t.Run("reject missing and expired evidence before save", func(t *testing.T) {
		for _, until := range []time.Time{{}, time.Now().Add(-time.Second)} {
			if receipt, err := replace(t, "invalid-evidence", 0, p1, 1, until); receipt != nil || !errors.Is(err, ErrManifestEvidenceExpired) {
				t.Fatalf("expected evidence expiry, got %+v (%v)", receipt, err)
			}
		}
	})
	t.Run("commit and replay across policy change", func(t *testing.T) {
		first, err := replace(t, "p1-saved", 0, p1, 1, time.Now().Add(time.Minute))
		if err != nil || first == nil || first.Revision != 1 || first.Result != ResultSaved {
			t.Fatalf("expected p1 save, got %+v (%v)", first, err)
		}
		setPolicy(t, p2, 2)
		replayed, err := repo.Replace(t.Context(), request("p1-saved", p1, 1), func(_ *Snapshot, old *Receipt) (Decision, error) {
			if old == nil || old.ID != first.ID {
				t.Fatalf("expected the original receipt, got %+v", old)
			}
			return Decision{}, nil
		})
		if err != nil || replayed == nil || replayed.ID != first.ID || replayed.Revision != first.Revision {
			t.Fatalf("expected exact replay with p2 installed, got %+v (%v)", replayed, err)
		}
		stale, err := repo.Replace(t.Context(), request("p1-stale", p1, 1), func(_ *Snapshot, _ *Receipt) (Decision, error) {
			t.Fatal("a denial from a superseded epoch reached the decision callback")
			return Decision{}, nil
		})
		if stale != nil || !errors.Is(err, ErrProfileChanged) {
			t.Fatalf("expected dependency failure for stale p1, got %+v (%v)", stale, err)
		}
		current, err := replace(t, "p2-current", 1, p2, 2, time.Now().Add(time.Minute))
		if err != nil || current == nil || current.Revision != 1 || current.Result != ResultAlreadyCurrent {
			t.Fatalf("expected p2 already_current, got %+v (%v)", current, err)
		}
		setPolicy(t, p1, 3)
		if stale, err := replace(t, "p1-aba", 1, p1, 1, time.Now().Add(time.Minute)); stale != nil || !errors.Is(err, ErrProfileChanged) {
			t.Fatalf("expected pre-cutover p1 proof to fail after policy restoration, got %+v (%v)", stale, err)
		}
		setPolicy(t, p2, 4)
	})
	t.Run("defer trusted receipt checks to commit", func(t *testing.T) {
		for _, tt := range []struct {
			name, policyRevision, wantConstraint string
		}{
			{"old-writer", "", "trusted_build_policy_current"},
			{"wrong-epoch", "p1", "trusted_build_policy_current"},
			{"expire-after-receipt", "p2", "trusted_build_evidence_current"},
		} {
			t.Run(tt.name, func(t *testing.T) {
				ctx := t.Context()
				mutation := request(tt.name, p2, 4)
				err := repo.protected(ctx, target, pgx.ReadCommitted, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
					if _, err := tx.Exec(ctx, `SELECT confirmed FROM iori.lock_environment($1, $2, $3, $4)`, target.args()...); err != nil {
						return false, err
					}
					current, err := readCurrent(ctx, tx, target)
					if err != nil || current == nil {
						t.Fatalf("expected current declaration: %v", err)
					}
					candidate := decision(1, time.Time{})
					if tt.name == "expire-after-receipt" {
						changed := *candidate.Snapshot
						changed.Digest = "sha256:" + strings.Repeat("b", 64)
						candidate.Snapshot = &changed
					}
					if _, err := save(ctx, tx, mutation, current, candidate); err != nil {
						return false, err
					}
					if tt.policyRevision == "" {
						return true, nil
					}
					// The write succeeded and only the deferred receipt guard remains.
					const bind = `SELECT pg_catalog.set_config('iori.trusted_build_operation', $1, true),
						pg_catalog.set_config('iori.trusted_build_policy_id', $2, true),
						pg_catalog.set_config('iori.trusted_build_policy_revision', $3, true),
						pg_catalog.set_config('iori.trusted_build_generation', $4::bigint::text, true),
						pg_catalog.set_config('iori.trusted_build_usable_until',
							(pg_catalog.clock_timestamp() + interval '100 milliseconds')::text, true)`
					if _, err := tx.Exec(ctx, bind, mutation.OperationID, p2.ID, tt.policyRevision, mutation.ExpectedTrustedBuildGeneration); err != nil {
						return false, err
					}
					if tt.name == "expire-after-receipt" {
						const wait = `SELECT pg_catalog.pg_sleep_until(pg_catalog.current_setting('iori.trusted_build_usable_until')::timestamptz)`
						if _, err := tx.Exec(ctx, wait); err != nil {
							return false, err
						}
					}
					return true, nil
				})
				if !trustedBuildDatabaseError(err, "23514", tt.wantConstraint) {
					t.Fatalf("expected deferred %s, got %v", tt.wantConstraint, err)
				}
			})
		}
		const footprint = `SELECT
			(SELECT count(*) FROM iori.spec_revisions WHERE environment_id = $1),
			(SELECT count(*) FROM iori.operation_receipts WHERE environment_id = $1),
			(SELECT count(*) FROM iori.audit_events WHERE environment_id = $1)`
		var revisions, receipts, audits int
		if err := admin.QueryRow(t.Context(), footprint, protectedEnv).Scan(&revisions, &receipts, &audits); err != nil ||
			revisions != 1 || receipts != 2 || audits != 2 {
			t.Fatalf("expected one revision and two admitted receipts/audits, got %d/%d/%d (%v)", revisions, receipts, audits, err)
		}
	})
	t.Run("refuse schema rollback while policy is active", func(t *testing.T) {
		if err := Rollback(t.Context(), admin); !trustedBuildDatabaseError(err, "0A000", "") {
			t.Fatalf("expected refusal to drop active trusted-build protection: %v", err)
		}
		readPolicy(t, p2, 4)
	})
	t.Run("keep an activated generation when returning to base", func(t *testing.T) {
		setPolicy(t, TrustedBuildPolicy{}, 5)
		if stale, err := replace(t, "base-stale", 1, TrustedBuildPolicy{}, 0, time.Time{}); stale != nil || !errors.Is(err, ErrProfileChanged) {
			t.Fatalf("expected rejection of the earlier base attempt, got %+v (%v)", stale, err)
		}
		if current, err := replace(t, "base-current", 1, TrustedBuildPolicy{}, 5, time.Time{}); err != nil || current == nil || current.Result != ResultAlreadyCurrent {
			t.Fatalf("expected base receipt with the current generation, got %+v (%v)", current, err)
		}
	})
	t.Run("legacy_protected_to_base_requires_owner_fence", func(t *testing.T) {
		testLegacyTrustedBuildTransition(t, repo, admin, runtime)
	})
	t.Run("authenticated_owner_fences_publish_cutover", func(t *testing.T) {
		testTrustedBuildOwnerFences(t, repo, cluster, admin, runtime)
	})
}

func trustedBuildDatabaseError(err error, code, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == code && pgErr.ConstraintName == constraint
}
