// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestVaultProjectionProjectPages(t *testing.T) {
	repo, admin, wal := vaultProjectionProjectPagesFixture(t)
	ctx := t.Context()
	const account, project = "projection-account", "projection-project"
	reservationFixtureExec(t, admin, `INSERT INTO iori.applications
		(account_id, project_id, application_id, name, confirmed, created_at) VALUES
		('projection-account','projection-project','z-app','z-app',true,'2026-12-01T07:08:09.321Z'),
		('projection-account','projection-project','A-app','A-app',true,'2026-12-01T07:08:09.321-02:00'),
		('projection-account','projection-project','pending-app','pending-app',false,now()),
		('projection-account','foreign-project','foreign-project-app','foreign-project-app',true,now()),
		('foreign-account','projection-project','foreign-account-app','foreign-account-app',true,now());
		INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed, created_at)
		SELECT 'projection-account', 'projection-project', app.id, app.prefix || lpad(i::text, 3, '0'),
			app.prefix || lpad(i::text, 3, '0'), true, '2026-12-02T12:02:03.456+03:00'::timestamptz
		FROM (VALUES ('A-app','A-env-'),('z-app','z-env-')) AS app(id,prefix), generate_series(1, 65) AS i
		ORDER BY i DESC, app.id DESC;
		INSERT INTO iori.environments (account_id, project_id, application_id, environment_id, name, confirmed) VALUES
		('projection-account','projection-project','A-app','pending-environment','pending-environment',false),
		('projection-account','projection-project','pending-app','blocked-environment','blocked-environment',true),
		('projection-account','foreign-project','foreign-project-app','foreign-project-environment','foreign-project-environment',true),
		('foreign-account','projection-project','foreign-account-app','foreign-account-environment','foreign-account-environment',true);`)

	readEpoch := func() VaultProjectionProjectEpoch {
		t.Helper()
		epoch, err := repo.ReadVaultProjectionProjectEpoch(ctx, account, project)
		if err != nil || epoch.WALGeneration != 1 || len(epoch.Digest) != len("sha256:")+sha256.Size*2 {
			t.Fatalf("project epoch = %+v, %v", epoch, err)
		}
		return epoch
	}
	before := readEpoch()
	if before.Count != 130 {
		t.Fatalf("initial confirmed roster = %d, want 130", before.Count)
	}
	first, err := repo.ReadVaultProjectionEnvironmentPage(ctx, account, project, nil, 2)
	wantCursor := VaultProjectionEnvironmentCursor{ApplicationID: "A-app", EnvironmentID: "A-env-002"}
	if err != nil || first.WALGeneration != before.WALGeneration || len(first.Environments) != 2 ||
		first.Environments[0].EnvironmentID != "A-env-001" || first.Next == nil || *first.Next != wantCursor {
		t.Fatalf("first page = %+v, %v", first, err)
	}
	reservationFixtureExec(t, admin, `INSERT INTO iori.environments
		(account_id, project_id, application_id, environment_id, name, confirmed)
		VALUES ('projection-account','projection-project','A-app','A-env-000','A-env-000',true)`)
	second, err := repo.ReadVaultProjectionEnvironmentPage(ctx, account, project, first.Next, 2)
	if err != nil || len(second.Environments) != 2 || second.Environments[0].EnvironmentID != "A-env-003" {
		t.Fatalf("page after insertion before cursor = %+v, %v", second, err)
	}
	after := readEpoch()
	if after.Count != before.Count+1 || after.Digest == before.Digest {
		t.Fatalf("epoch did not detect an insertion before the cursor: before=%+v after=%+v", before, after)
	}
	var want []VaultProjectionEnvironmentCursor
	for i := 0; i <= 65; i++ {
		want = append(want, VaultProjectionEnvironmentCursor{ApplicationID: "A-app", EnvironmentID: fmt.Sprintf("A-env-%03d", i)})
	}
	for i := 1; i <= 65; i++ {
		want = append(want, VaultProjectionEnvironmentCursor{ApplicationID: "z-app", EnvironmentID: fmt.Sprintf("z-env-%03d", i)})
	}
	var got []VaultProjectionEnvironmentCursor
	var cursor *VaultProjectionEnvironmentCursor
	for len(got) < len(want) {
		page, err := repo.ReadVaultProjectionEnvironmentPage(ctx, account, project, cursor, MaxVaultProjectionEnvironmentPage)
		if err != nil || len(page.Environments) == 0 || page.WALGeneration != after.WALGeneration {
			t.Fatalf("page after %+v = %+v, %v", cursor, page, err)
		}
		for _, environment := range page.Environments {
			got = append(got, VaultProjectionEnvironmentCursor{ApplicationID: environment.ApplicationID, EnvironmentID: environment.EnvironmentID})
		}
		if page.Next == nil {
			break
		}
		if len(page.Environments) != MaxVaultProjectionEnvironmentPage || *page.Next != got[len(got)-1] {
			t.Fatalf("unexpected continuation after %d environments: %+v", len(got), page.Next)
		}
		cursor = page.Next
	}
	if !slices.Equal(got, want) || readEpoch() != after {
		t.Fatalf("stable roster = %v, want %v", got, want)
	}

	target := Address{AccountID: account, ProjectID: project, ApplicationID: "A-app", EnvironmentID: "A-env-001"}
	environment, err := repo.ReadVaultProjectionEnvironment(ctx, target)
	wantEnvironment := VaultProjectionEnvironment{
		ApplicationID: target.ApplicationID, EnvironmentID: target.EnvironmentID,
		ApplicationVersion: time.Date(2026, 12, 1, 9, 8, 9, 0, time.UTC),
		EnvironmentVersion: time.Date(2026, 12, 2, 9, 2, 3, 0, time.UTC),
	}
	if err != nil || environment != wantEnvironment || first.Environments[0] != wantEnvironment {
		t.Fatalf("point read = %+v, page row = %+v, error = %v", environment, first.Environments[0], err)
	}
	reservationFixtureExec(t, admin, `UPDATE iori.environments SET created_at = created_at + interval '100 milliseconds'
		WHERE environment_id = 'A-env-001'`)
	if epoch := readEpoch(); epoch != after {
		t.Fatalf("subsecond-only source variation changed the epoch: before=%+v after=%+v", after, epoch)
	}
	reservationFixtureExec(t, admin, `UPDATE iori.environments SET created_at = created_at + interval '1 second'
		WHERE environment_id = 'A-env-001'`)
	if epoch := readEpoch(); epoch.Count != after.Count || epoch.Digest == after.Digest {
		t.Fatalf("epoch did not detect source version movement with unchanged count: before=%+v after=%+v", after, epoch)
	}

	for _, target := range []Address{
		{account, project, "A-app", "pending-environment"},
		{account, project, "pending-app", "blocked-environment"},
		{account, project, "foreign-account-app", "foreign-account-environment"},
		{account, project, "foreign-project-app", "foreign-project-environment"},
		{account, project, "z-app", "A-env-001"},
	} {
		if environment, err := repo.ReadVaultProjectionEnvironment(ctx, target); environment != (VaultProjectionEnvironment{}) || !errors.Is(err, ErrNotFound) {
			t.Fatalf("unconfirmed or foreign point %+v = %+v, %v", target, environment, err)
		}
	}
	const emptyProject = "empty-project"
	page, err := repo.ReadVaultProjectionEnvironmentPage(ctx, account, emptyProject, nil, MaxVaultProjectionEnvironmentPage)
	if err != nil || page.WALGeneration != 1 || page.Environments == nil || len(page.Environments) != 0 || page.Next != nil {
		t.Fatalf("confirmed empty page = %+v, %v", page, err)
	}
	emptyDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("[]")))
	if epoch, err := repo.ReadVaultProjectionProjectEpoch(ctx, account, emptyProject); err != nil ||
		epoch != (VaultProjectionProjectEpoch{WALGeneration: 1, Digest: emptyDigest}) {
		t.Fatalf("confirmed empty epoch = %+v, %v", epoch, err)
	}

	wal.reject.Store(true)
	for _, targetProject := range []string{project, emptyProject} {
		if epoch, err := repo.ReadVaultProjectionProjectEpoch(ctx, account, targetProject); epoch != (VaultProjectionProjectEpoch{}) || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("unconfirmed epoch for %s = %+v, %v", targetProject, epoch, err)
		}
		page, err := repo.ReadVaultProjectionEnvironmentPage(ctx, account, targetProject, nil, MaxVaultProjectionEnvironmentPage)
		if page.WALGeneration != 0 || page.Environments != nil || page.Next != nil || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("unconfirmed page for %s = %+v, %v", targetProject, page, err)
		}
	}
	for _, target := range []Address{target, {account, emptyProject, "A-app", "A-env-001"}} {
		if environment, err := repo.ReadVaultProjectionEnvironment(ctx, target); environment != (VaultProjectionEnvironment{}) || !errors.Is(err, ErrWALUnavailable) {
			t.Fatalf("unconfirmed point %+v = %+v, %v", target, environment, err)
		}
	}
}

func vaultProjectionProjectPagesFixture(t *testing.T) (*Store, *pgxpool.Pool, *vaultFixtureWAL) {
	t.Helper()
	socket := os.Getenv("IORI_DL01_SOCKET")
	if socket == "" {
		t.Skip("requires the isolated PostgreSQL fixture (IORI_DL01_SOCKET)")
	}
	ctx := t.Context()
	const adminRole, runtimeRole, database = "iori_dl01_admin", "iori_projection_roster_runtime", "iori_projection_roster_test"
	cluster := reservationFixturePool(t, socket, adminRole, "postgres")
	var isolated bool
	if err := cluster.QueryRow(ctx, `SELECT current_setting('cluster_name') = 'iori-dl01'
		AND current_setting('server_version_num')::integer BETWEEN 180000 AND 189999
		AND inet_server_addr() IS NULL AND current_user = 'iori_dl01_admin'`).Scan(&isolated); err != nil || !isolated {
		t.Fatalf("isolated PostgreSQL 18 fixture required: %v", err)
	}
	cleanup := func(statement string) {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := cluster.Exec(ctx, statement); err != nil {
				t.Errorf("remove Project projection fixture: %v", err)
			}
		})
	}
	reservationFixtureExec(t, cluster, `CREATE DATABASE iori_projection_roster_test`)
	cleanup(`DROP DATABASE iori_projection_roster_test`)
	admin := reservationFixturePool(t, socket, adminRole, database)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	reservationFixtureExec(t, cluster, `CREATE ROLE iori_projection_roster_runtime LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION;
		GRANT iori_runtime TO iori_projection_roster_runtime`)
	cleanup(`DROP ROLE iori_projection_roster_runtime`)
	wal := new(vaultFixtureWAL)
	repo, err := New(reservationFixturePool(t, socket, runtimeRole, database), wal)
	if err != nil {
		t.Fatal(err)
	}
	return repo, admin, wal
}
