// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestImageImportStoreDurableIntentAndClaim(t *testing.T) {
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_image_import_runtime", "iori_image_import_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
	    AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
	    AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated)
	if err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	reservationFixtureExec(t, cluster, "CREATE DATABASE "+database)
	reservationFixtureExec(t, cluster, "CREATE ROLE "+runtimeRole+" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION")
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, query := range []string{"DROP DATABASE " + database, "DROP ROLE " + runtimeRole} {
			if _, err := cluster.Exec(cleanup, query); err != nil {
				t.Errorf("clean up image import fixture: %v", err)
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

	digest := "sha256:" + strings.Repeat("a", 64)
	intent := ImageImportIntent{Installation: "iori-kind", Address: Address{AccountID: "account", ProjectID: "project", ApplicationID: "app"},
		Digest: digest, Source: "fixture.test:5055/iori/imports/notes@" + digest}
	permit := ImageImportPermit{ID: "permit-1", Subject: "user:requester", TokenID: "revocation-key",
		RegistrationVersion: time.Now().Truncate(time.Microsecond), Expires: time.Now().Add(time.Minute).Truncate(time.Microsecond)}
	request := func(expected string) {
		t.Helper()
		if result, err := repo.RequestImageImport(ctx, intent, permit); err != nil || result != expected {
			t.Fatalf("expected intent %q, got %q with %v", expected, result, err)
		}
	}
	request("pending")
	foreign := intent
	foreign.Source = "fixture.test:5055/iori/imports/other@" + digest
	if _, err := repo.RequestImageImport(ctx, foreign, permit); !errors.Is(err, ErrImageImportConflict) {
		t.Fatalf("source replacement was not refused: %v", err)
	}

	if _, err := runtime.Exec(ctx, "UPDATE iori.application_image_imports SET source = $1", foreign.Source); !imageImportPrivilegeDenied(err) {
		t.Fatalf("runtime altered the immutable request: %v", err)
	}
	if _, err := runtime.Exec(ctx, "DELETE FROM iori.application_image_imports"); !imageImportPrivilegeDenied(err) {
		t.Fatalf("runtime discarded the import receipt: %v", err)
	}
	if claims, err := repo.ClaimImageImports(ctx, "foreign", "foreign-claim"); err != nil || len(claims) != 0 {
		t.Fatalf("a different installation claimed the import: %v", err)
	}

	unconfirmed, err := New(runtime, readinessFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	if claims, err := unconfirmed.ClaimImageImports(ctx, intent.Installation, "unconfirmed"); err == nil || len(claims) != 0 {
		t.Fatalf("WAL failure released an unconfirmed claim for publishing: %v", err)
	}
	reservationFixtureExec(t, admin, "UPDATE iori.application_image_imports SET claim_until = clock_timestamp() - interval '1 second'")

	type result struct {
		claims []ImageImportClaim
		err    error
	}
	results := make(chan result, 2)
	var workers sync.WaitGroup
	for _, id := range []string{"claim-1", "claim-2"} {
		workers.Go(func() {
			claims, err := repo.ClaimImageImports(ctx, intent.Installation, id)
			results <- result{claims, err}
		})
	}
	workers.Wait()
	close(results)
	var selected []ImageImportClaim
	for r := range results {
		if r.err != nil {
			t.Fatal(r.err)
		}
		selected = append(selected, r.claims...)
	}
	if len(selected) != 1 || selected[0].Intent != intent || selected[0].Permit.Subject != permit.Subject ||
		!selected[0].Permit.Expires.Equal(permit.Expires.Truncate(time.Microsecond)) {
		t.Fatalf("expected one bounded claim, got %d", len(selected))
	}

	// Simulate a crashed API replica. Its expired claim cannot settle work a new
	// replica has resumed, including after another authorized retry refreshed it.
	reservationFixtureExec(t, admin, "UPDATE iori.application_image_imports SET claim_until = clock_timestamp() - interval '1 second'")
	restarted, err := New(runtime, reservationFixtureWAL{})
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := restarted.ClaimImageImports(ctx, intent.Installation, "recovered")
	if err != nil || len(recovered) != 1 {
		t.Fatalf("could not recover expired claim: %v", err)
	}
	terminal := ImageImportProgress{
		State: "published", AccountUID: "243d082c-feba-4474-bdb1-974456ad496e", JobUID: "cabd082c-feba-4474-bdb1-974456ad496e",
	}
	if err := repo.FinishImageImport(ctx, selected[0], terminal); !errors.Is(err, ErrImageImportClaimLost) {
		t.Fatalf("stale attempt settled the order: %v", err)
	}
	permit.ID, permit.Subject = "permit-2", "user:next-verified-requester"
	request("pending")
	if err := restarted.FinishImageImport(ctx, recovered[0], ImageImportProgress{State: "parked"}); err != nil {
		t.Fatal(err)
	}
	latest, err := restarted.ClaimImageImports(ctx, intent.Installation, "current")
	if err != nil || len(latest) != 1 || latest[0].Permit.ID != permit.ID || latest[0].Permit.Subject != permit.Subject {
		t.Fatalf("parking an expired permit lost the fresh authorized retry: %v", err)
	}
	observed, err := restarted.ReadImageImportClaim(ctx, intent.Installation, intent.Address, intent.Digest, latest[0].ID)
	if err != nil || observed != latest[0] {
		t.Fatalf("claim readback differs: %v", err)
	}
	if _, err := unconfirmed.ReadImageImportClaim(ctx, intent.Installation, intent.Address, intent.Digest, latest[0].ID); err == nil {
		t.Fatal("readback exposed an unconfirmed claim")
	}
	if err := restarted.FinishImageImport(ctx, latest[0], terminal); err != nil {
		t.Fatal(err)
	}

	another := intent
	another.Digest = "sha256:" + strings.Repeat("b", 64)
	another.Source = "fixture.test:5055/iori/imports/other@" + another.Digest
	if _, err := restarted.RequestImageImport(ctx, another, permit); err != nil {
		t.Fatal(err)
	}
	if claims, err := restarted.ClaimImageImports(ctx, intent.Installation, "blocked"); err != nil || len(claims) != 0 {
		t.Fatalf("another digest shared the live application account while a receipt was awaiting cleanup: %v", err)
	}
	reservationFixtureExec(t, admin, "UPDATE iori.application_image_imports SET next_attempt = clock_timestamp() WHERE state = 'published'")
	cleanup, err := restarted.ClaimImageImports(ctx, intent.Installation, "cleanup")
	if err != nil || len(cleanup) != 1 || cleanup[0].State != "published" ||
		cleanup[0].AccountUID != terminal.AccountUID || cleanup[0].JobUID != terminal.JobUID {
		t.Fatalf("restarter failed to read exact cleanup receipt: %v", err)
	}
	if err := restarted.FinishImageImport(ctx, cleanup[0], ImageImportProgress{State: "cleaned"}); err != nil {
		t.Fatal(err)
	}
	if replay, err := restarted.ClaimImageImports(ctx, intent.Installation, "other"); err != nil || len(replay) != 1 || replay[0].Intent != another {
		t.Fatalf("another digest did not start after cleanup: %v", err)
	}
	request("published")
	assertReservationCount(t, admin, 1, "SELECT count(*) FROM iori.application_image_imports WHERE state = 'published' AND next_attempt IS NULL AND permit_token_id = '' AND publisher_job_uid IS NOT NULL")
	if err := Rollback(ctx, admin); err == nil || !strings.Contains(err.Error(), "cannot remove persisted application image publisher receipts") {
		t.Fatalf("migration rollback did not protect saved outcomes: %v", err)
	}
}

func imageImportPrivilegeDenied(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "42501"
}
