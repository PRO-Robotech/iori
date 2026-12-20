// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestMigrationRequiresSeparateCredentials(t *testing.T) {
	for _, test := range []struct{ name, dsn string }{
		{"runtime", "postgresql://iori_example_app:private@db/application?sslmode=verify-full"},
		{"owner", "postgresql://app_migration:private@db/application?sslmode=verify-full"},
		{"wrong database", "postgresql://iori_migrate_0123456789abcdef0123456789abcdef:private@db/postgres?sslmode=verify-full"},
		{"plaintext", "postgresql://iori_migrate_0123456789abcdef0123456789abcdef:private@127.0.0.1/application?sslmode=disable"},
		{"other connection options", "postgresql://iori_migrate_0123456789abcdef0123456789abcdef:private@db/application?connect_timeout=5&sslmode=verify-full&options=-csearch_path=public"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("MIGRATION_DATABASE_URL", test.dsn)
			t.Setenv("MIGRATION_DATABASE_CA", "invalid")
			if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "migration credentials") {
				t.Fatal("HTTP service accepted the migration login")
			}
			if _, err := migrationConfig(); err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("unsafe migration configuration")
			}
			t.Setenv("APP_WRITE_TOKEN", rand.Text())
			if _, err := migrationConfig(); err == nil || !strings.Contains(err.Error(), "HTTP service credentials") {
				t.Fatal("accepted a mixed-purpose Job")
			}
		})
	}
}

// Set IORI_NOTES_POSTGRES_BIN to a PostgreSQL 18 server bin directory.
// Always create our own disposable instance, never connect to a site DSN.
func notesPostgres(t *testing.T) (*pgx.Conn, string, string) {
	t.Helper()
	bin := os.Getenv("IORI_NOTES_POSTGRES_BIN")
	if bin == "" {
		t.Skip("set IORI_NOTES_POSTGRES_BIN for the PostgreSQL 18 integration test")
	}
	dir := t.TempDir()
	run := func(program string, args ...string) {
		t.Helper()
		cmd := exec.Command(program, args...)
		cmd.Dir = dir
		cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin", "HOME=" + dir}
		if err := cmd.Run(); err != nil {
			t.Fatalf("fixture %s: %v", filepath.Base(program), err)
		}
	}
	run(filepath.Join(bin, "initdb"), "-D", "data", "-U", "notes_fixture", "--locale=C", "--encoding=UTF8", "--auth-local=trust", "--auth-host=reject", "--no-instructions")
	run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=notes-test", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "data/server.key", "-out", "data/server.crt")
	if err := os.Chmod(filepath.Join(dir, "data/server.key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data/pg_hba.conf"), []byte("local all all trust\nhostssl application all 127.0.0.1/32 scram-sha-256\n"), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	flags := fmt.Sprintf("-p %d -c listen_addresses=127.0.0.1 -c unix_socket_directories=. -c unix_socket_permissions=0700 -c ssl=on", port)
	run(filepath.Join(bin, "pg_ctl"), "-D", "data", "-l", "postgres.log", "-w", "-t", "20", "-o", flags, "start")
	t.Cleanup(func() { run(filepath.Join(bin, "pg_ctl"), "-D", "data", "-m", "fast", "-w", "stop") })
	connect := func(db string) *pgx.Conn {
		dsn := fmt.Sprintf("host=%s port=%d user=notes_fixture dbname=%s sslmode=disable", filepath.Join(dir, "data"), port, db)
		conn, err := pgx.Connect(t.Context(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close(context.Background()) })
		return conn
	}
	admin := connect("postgres")
	if _, err := admin.Exec(t.Context(), "CREATE DATABASE application"); err != nil {
		t.Fatal(err)
	}
	return connect("application"), fmt.Sprintf("127.0.0.1:%d", port), filepath.Join(dir, "data/server.crt")
}

func TestMigrationAndHTTPPostgres(t *testing.T) {
	ctx := t.Context()
	admin, host, ca := notesPostgres(t)
	for _, key := range []string{"APP_WRITE_TOKEN", "DATABASE_URL", "MIGRATION_DATABASE_URL", "MIGRATION_DATABASE_CA"} {
		for _, suffix := range []string{"", "_FILE"} {
			t.Setenv(key+suffix, "")
			if err := os.Unsetenv(key + suffix); err != nil {
				t.Fatal(err)
			}
		}
	}
	sql := func(query string) {
		t.Helper()
		if _, err := admin.Exec(ctx, query); err != nil {
			t.Fatal("fixture SQL failed")
		}
	}
	login := fmt.Sprintf("iori_migrate_%x", sha256.Sum256([]byte(rand.Text())))[:45]
	migrationPassword, runtimePassword := rand.Text(), rand.Text()
	sql(fmt.Sprintf(`
		CREATE ROLE app_migration NOLOGIN;
		CREATE ROLE iori_schema_migrator NOLOGIN;
		CREATE ROLE %s LOGIN NOINHERIT PASSWORD '%s' VALID UNTIL '%s';
		CREATE ROLE iori_example_app LOGIN PASSWORD '%s';
		GRANT iori_schema_migrator TO %s WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
		REVOKE ALL ON DATABASE application FROM PUBLIC;
		GRANT CONNECT ON DATABASE application TO iori_example_app, %s;
		CREATE SCHEMA iori_example AUTHORIZATION app_migration;
		GRANT USAGE, CREATE ON SCHEMA iori_example TO iori_schema_migrator;
		GRANT USAGE ON SCHEMA iori_example TO iori_example_app;
	`, login, migrationPassword, time.Now().Add(5*time.Minute).UTC().Format(time.RFC3339), runtimePassword, login, login))

	migrationURL := fmt.Sprintf("postgresql://%s:%s@%s/application?connect_timeout=5&sslmode=verify-full", login, migrationPassword, host)
	t.Setenv("MIGRATION_DATABASE_URL", migrationURL)
	t.Setenv("MIGRATION_DATABASE_CA_FILE", ca)
	cfg, err := migrationConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify || cfg.RequireAuth != "scram-sha-256" {
		t.Fatal("migration requires verified TLS and SCRAM")
	}
	// A failed permission check must roll back both DDL and receipt.
	sql("GRANT CREATE ON SCHEMA iori_example TO iori_example_app")
	if err := runMigration(ctx); err == nil {
		t.Fatal("unexpected runtime CREATE permitted")
	}
	var clean bool
	err = admin.QueryRow(ctx, "SELECT to_regclass('iori_example.notes') IS NULL AND to_regclass('iori_example.notes_migrations') IS NULL").Scan(&clean)
	if err != nil || !clean {
		t.Fatal("partial schema survived the failed migration")
	}
	sql("REVOKE CREATE ON SCHEMA iori_example FROM iori_example_app")
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- runMigration(ctx) }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	runtimeURL := fmt.Sprintf("postgresql://iori_example_app:%s@%s/application?sslmode=verify-full", runtimePassword, host)
	pem, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	poolConfig, err := postgresConfig(runtimeURL, string(pem))
	if err != nil {
		t.Fatal(err)
	}
	token := rand.Text() + rand.Text()
	newService := func(marker string) (notesApp, *pgxpool.Pool) {
		db, err := pgxpool.NewWithConfig(ctx, poolConfig.Copy())
		if err != nil {
			t.Fatal("cannot open runtime pool")
		}
		return notesApp{db: db, marker: marker, writeToken: sha256.Sum256([]byte(token))}, db
	}
	app, pool := newService("first")
	defer pool.Close()
	call := func(method, path, text, authorization string, want int) []byte {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(text))
		req.Header.Set("Content-Type", "application/json")
		if authorization != "" {
			req.Header.Set("Authorization", "Bearer "+authorization)
		}
		rec := httptest.NewRecorder()
		app.routes().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, rec.Code, want)
		}
		return rec.Body.Bytes()
	}
	call(http.MethodGet, "/readyz", "", "", 200)
	call(http.MethodPost, "/notes", `{"text":"denied"}`, "", 401)
	var created note
	if err := json.Unmarshal(call(http.MethodPost, "/notes", `{"text":"local round trip"}`, token, 201), &created); err != nil || created.ID == "" {
		t.Fatal("note was not created")
	}
	for _, denied := range []string{"SET ROLE iori_schema_migrator", "CREATE TABLE iori_example.bad(id int)", "UPDATE iori_example.notes SET body='unexpected'", "DELETE FROM iori_example.notes", "SELECT * FROM iori_example.notes_migrations"} {
		_, err := pool.Exec(ctx, denied)
		var failure *pgconn.PgError
		if !errors.As(err, &failure) || failure.Code != "42501" {
			t.Fatalf("expected insufficient privileges for %q", denied)
		}
	}
	pool.Close()
	if err := runMigration(ctx); err != nil {
		t.Fatal(err)
	}
	app, pool = newService("second")
	defer pool.Close()
	read := func() {
		var got struct {
			Marker string
			Note   note
		}
		if err := json.Unmarshal(call(http.MethodGet, "/notes/"+created.ID, "", "", 200), &got); err != nil || got.Note.Text != "local round trip" || got.Marker != "second" {
			t.Fatal("note did not survive restart")
		}
	}
	read()
	sql("UPDATE iori_example.notes_migrations SET checksum=decode(repeat('00',32),'hex')")
	if err := runMigration(ctx); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatal("migration digest drift was accepted")
	}
	read()
}
