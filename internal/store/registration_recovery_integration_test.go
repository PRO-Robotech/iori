// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRegistrationFederationClaimStore(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole = "iori_dl01_admin", "iori_federation_claim_runtime"
	const database = "iori_federation_claim_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, "CREATE DATABASE "+database)
	reservationFixtureExec(t, cluster, "CREATE ROLE "+runtimeRole+" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range []string{"DROP DATABASE " + database, "DROP ROLE " + runtimeRole} {
			if _, err := cluster.Exec(cleanup, query); err != nil {
				t.Errorf("clean up federation claim fixture: %v", err)
			}
		}
	})
	admin := reservationFixturePool(t, socket, adminRole, database)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, cluster, "GRANT iori_runtime TO "+runtimeRole)
	runtime := reservationFixturePool(t, socket, runtimeRole, database)
	repo, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("scope and concurrent journals", func(t *testing.T) {
		reservation, version := reserveFederationClaimFixture(t, repo)
		started, journal := ids.NewID("ior"), ids.NewID("ior")
		account, operation := ids.NewID("sva"), ids.NewID("iop")

		assertFederationClaim(t, repo, reservation, journal, account, operation, false)
		assertServiceAccountClaim(t, repo, reservation, started, false)
		confirmFederationClaimFixture(t, repo, reservation, ConfirmApplicationRPC, version)
		assertFederationClaim(t, repo, reservation, journal, account, operation, false)
		assertServiceAccountClaim(t, repo, reservation, started, false)
		confirmFederationClaimFixture(t, repo, reservation, ConfirmEnvironmentRPC, version)
		assertFederationClaim(t, repo, reservation, journal, account, operation, false)
		assertServiceAccountClaim(t, repo, reservation, started, true)
		assertServiceAccountClaim(t, repo, reservation, journal, false)

		for _, tc := range []struct {
			name   string
			mutate func(*Receipt)
		}{
			{"account", func(r *Receipt) { r.Address.AccountID = ids.NewID("acc") }},
			{"project", func(r *Receipt) { r.Address.ProjectID = ids.NewID("prj") }},
			{"application", func(r *Receipt) { r.Address.ApplicationID = ids.NewID("iap") }},
			{"environment", func(r *Receipt) { r.Address.EnvironmentID = ids.NewID("ien") }},
			{"owner", func(r *Receipt) { r.OwnerAccountID = ids.NewID("acc") }},
			{"subject", func(r *Receipt) { r.SubjectID = "user:" + ids.NewID("usr") }},
			{"client", func(r *Receipt) { r.ClientID = "other-oauth-client" }},
			{"profile", func(r *Receipt) { r.RecoveryProfile = "v1-" + strings.Repeat("f", 64) }},
			{"operation", func(r *Receipt) { r.ID = ids.NewID("ior") }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				changed := reservation
				tc.mutate(&changed)
				assertFederationClaim(t, repo, changed, journal, account, operation, false)
			})
		}
		assertFederationClaim(t, repo, reservation, "", account, operation, false)
		assertFederationClaim(t, repo, reservation, journal, ids.NewID("iop"), operation, false)
		assertFederationClaim(t, repo, reservation, journal, account, ids.NewID("ior"), false)
		assertFederationClaimSQLScope(t, runtime, reservation, journal, account, operation)
		assertReservationCount(t, admin, 0, `SELECT count(*) FROM iori.operation_receipts WHERE federation_recovery_claim IS NOT NULL`)

		// Both callers use valid journals distinct from the ServiceAccount
		// claim owner. They race for the same verified Kaname pair.
		type reply struct {
			key     string
			claimed bool
			err     error
		}
		second := ids.NewID("ior")
		start := make(chan struct{})
		outcomes := make(chan reply, 2)
		for _, key := range []string{journal, second} {
			go func() {
				<-start
				claimed, err := repo.ClaimRegistrationFederation(t.Context(), reservation, key, account, operation)
				outcomes <- reply{key, claimed, err}
			}()
		}
		close(start)
		var winner, loser string
		for range 2 {
			got := <-outcomes
			if got.err != nil {
				t.Errorf("claim failed: %v", got.err)
			} else if got.claimed {
				if winner != "" {
					t.Error("two journals received permission to begin federation")
				}
				winner = got.key
			} else {
				loser = got.key
			}
		}
		if winner == "" || loser == "" {
			t.Fatal("expected exactly one winning journal")
		}
		assertFederationClaim(t, repo, reservation, winner, account, operation, true)
		assertFederationClaim(t, repo, reservation, winner, ids.NewID("sva"), operation, false)
		assertFederationClaim(t, repo, reservation, winner, account, ids.NewID("iop"), false)
		assertFederationClaim(t, repo, reservation, loser, account, operation, false)
		assertFederationClaim(t, repo, reservation, started, account, operation, false)
		assertServiceAccountClaim(t, repo, reservation, started, true)
		assertFederationClaimRecord(t, admin, reservation.ID, started, winner, account, operation)

		app := reservation.Address
		app.EnvironmentID = ""
		_, err := repo.EnrollWorkloadIdentity(t.Context(), WorkloadEnrollmentRequest{
			Enrollment: WorkloadEnrollment{
				Address: app, ClusterID: "fixture-cluster", ServiceAccountID: account, ServiceAccountOperationID: operation,
				ClientID: ids.NewID("soc"), KanameOperationID: ids.NewID("iop"), NativeSourceVersion: version,
				Audience: "https://vault.invalid/workload", ExpiresAt: version.Add(time.Hour),
			},
			Creator:        Creator{reservation.SubjectID, reservation.SubjectKind, reservation.ClientID},
			OwnerAccountID: reservation.OwnerAccountID, Key: ids.NewID("ior"), OperationID: ids.NewID("ior"), RequestID: "enroll",
		})
		if err != nil {
			t.Fatal(err)
		}
		assertFederationClaim(t, repo, reservation, winner, account, operation, false)
		assertFederationClaim(t, repo, reservation, ids.NewID("ior"), account, operation, false)
		assertServiceAccountClaim(t, repo, reservation, started, false)
		assertFederationClaimRecord(t, admin, reservation.ID, started, winner, account, operation)
	})

	t.Run("WAL acknowledgment and exact retry", func(t *testing.T) {
		reservation, version := reserveFederationClaimFixture(t, repo)
		confirmFederationClaimFixture(t, repo, reservation, ConfirmApplicationRPC, version)
		confirmFederationClaimFixture(t, repo, reservation, ConfirmEnvironmentRPC, version)
		first, journal, other := ids.NewID("ior"), ids.NewID("ior"), ids.NewID("ior")
		account, operation := ids.NewID("sva"), ids.NewID("iop")
		assertServiceAccountClaim(t, repo, reservation, first, true)
		failing, err := New(runtime, readinessFixtureWAL{rejectSample: true})
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := failing.ClaimRegistrationFederation(t.Context(), reservation, other, account, operation); ok || !errors.Is(err, ErrWALSampleIneligible) {
			t.Fatalf("unapproved primary received a federation claim: %t, %v", ok, err)
		}
		failing, err = New(runtime, readinessFixtureWAL{})
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := failing.ClaimRegistrationFederation(t.Context(), reservation, journal, account, operation); ok || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("federation claim was acknowledged without WAL confirmation: %t, %v", ok, err)
		}
		assertFederationClaimRecord(t, admin, reservation.ID, first, journal, account, operation)
		assertFederationClaim(t, repo, reservation, other, account, operation, false)
		assertFederationClaim(t, repo, reservation, journal, account, operation, true)
	})

	t.Run("confirmation requires native receipts", func(t *testing.T) {
		reservation, version := reserveFederationClaimFixture(t, repo)
		confirmFederationClaimFixture(t, repo, reservation, ConfirmApplicationRPC, version)
		proof := confirmationFixtureProof("01234567-89ab-4def-8123-000000000003", "legacy-environment")
		legacy := confirmationFixtureRequest(reservation.Address, ConfirmEnvironmentRPC, ids.NewID("ior"))
		if _, err := repo.ConfirmRegistration(t.Context(), legacy, func(Registration, *Receipt) (ProofBinding, error) {
			return proof, nil
		}); err != nil {
			t.Fatal(err)
		}
		assertServiceAccountClaim(t, repo, reservation, ids.NewID("ior"), true)
		assertFederationClaim(t, repo, reservation, ids.NewID("ior"), ids.NewID("sva"), ids.NewID("iop"), false)
	})

	if err := Rollback(ctx, admin); err != nil {
		t.Fatalf("rollback with committed federation claims: %v", err)
	}
}

func reserveFederationClaimFixture(t *testing.T, repo *Store) (Receipt, time.Time) {
	t.Helper()
	app := "iap-" + strings.TrimPrefix(ids.NewID("iap"), "iap")
	env := "ien-" + strings.TrimPrefix(ids.NewID("ien"), "ien")
	request := fixtureReservation(ids.NewID("prj"), app, env, ids.NewID("ior"))
	request.Address.AccountID, request.OperationID = ids.NewID("acc"), ids.NewID("ior")
	request.SubjectID, request.RecoveryProfile = "user:"+ids.NewID("usr"), "v1-"+strings.Repeat("a", 64)
	reserved, err := repo.ReserveApplication(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	return *reserved, time.Now().UTC().Truncate(time.Microsecond)
}

func confirmFederationClaimFixture(t *testing.T, repo *Store, reservation Receipt, rpc string, version time.Time) {
	t.Helper()
	address := reservation.Address
	if rpc == ConfirmApplicationRPC {
		address.EnvironmentID = ""
	}
	request := confirmationFixtureRequest(address, rpc, ids.NewID("ior"))
	request.OperationID, request.SubjectID, request.SubjectKind, request.ClientID = ids.NewID("ior"), reservation.SubjectID, reservation.SubjectKind, reservation.ClientID
	request.OwnerAccountID, request.NativeSourceVersion = reservation.OwnerAccountID, version
	if _, err := repo.ConfirmRegistration(t.Context(), request, func(Registration, *Receipt) (ProofBinding, error) {
		return ProofBinding{NativeSourceVersion: version}, nil
	}); err != nil {
		t.Fatal(err)
	}
}

func assertFederationClaim(t *testing.T, repo *Store, reservation Receipt, key, account, operation string, want bool) {
	t.Helper()
	if claimed, err := repo.ClaimRegistrationFederation(t.Context(), reservation, key, account, operation); err != nil || claimed != want {
		t.Fatalf("federation claim = %t, want %t: %v", claimed, want, err)
	}
}

func assertServiceAccountClaim(t *testing.T, repo *Store, reservation Receipt, key string, want bool) {
	t.Helper()
	if claimed, err := repo.ClaimRegistrationWorkload(t.Context(), reservation, key); err != nil || claimed != want {
		t.Fatalf("ServiceAccount claim = %t, want %t: %v", claimed, want, err)
	}
}

func assertFederationClaimRecord(t *testing.T, pool *pgxpool.Pool, receipt, first, second, account, operation string) {
	t.Helper()
	const query = `SELECT workload_recovery_claim, federation_recovery_claim, federation_service_account_id,
		federation_service_account_operation_id FROM iori.operation_receipts WHERE operation_id = $1`
	var saved [4]string
	err := pool.QueryRow(t.Context(), query, receipt).Scan(&saved[0], &saved[1], &saved[2], &saved[3])
	if err != nil || saved != [4]string{first, second, account, operation} {
		t.Fatalf("stored claim coordinates did not match: %v", err)
	}
}

func assertFederationClaimSQLScope(t *testing.T, pool *pgxpool.Pool, reservation Receipt, journal, account, operation string) {
	t.Helper()
	ctx := t.Context()
	_, err := pool.Exec(ctx, `UPDATE iori.operation_receipts SET federation_recovery_claim = $1 WHERE operation_id = $2`, journal, reservation.ID)
	assertReservationSQLState(t, err, "42501")
	const query = `SELECT iori.claim_registration_federation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`
	args := append(reservation.Address.args(), reservation.ID, reservation.OwnerAccountID,
		reservation.SubjectID, reservation.ClientID, reservation.RecoveryProfile, journal, account, operation)
	app := reservation.Address
	app.EnvironmentID = ""
	for _, tc := range []struct {
		iso   pgx.TxIsoLevel
		scope Address
		code  string
	}{
		{pgx.ReadCommitted, reservation.Address, "42501"},
		{pgx.RepeatableRead, app, "25000"},
	} {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: tc.iso})
		if err != nil {
			t.Fatal(err)
		}
		if err := scopeTransaction(ctx, tx, tc.scope); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, query, args...)
		if abort := tx.Rollback(ctx); abort != nil {
			t.Fatal(abort)
		}
		assertReservationSQLState(t, err, tc.code)
	}
}
