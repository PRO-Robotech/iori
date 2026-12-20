// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package migratecmd

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// Run handles the trusted operator entry point for schema migrations.
func Run(args []string, stdout, stderr io.Writer) int {
	const usage = "Usage: iori-api migrate --dsn-file ABSOLUTE_PATH [--ca-file ABSOLUTE_PATH] [--timeout DURATION] [--require-wal]"
	flags := flag.NewFlagSet("iori-api migrate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dsnFile := flags.String("dsn-file", "", "path to the migration role PostgreSQL DSN file")
	var caFile string
	flags.Func("ca-file", "path to the PostgreSQL CA bundle (required for TCP)", func(path string) error {
		if path == "" {
			return errors.New("a CA file path is required")
		}
		caFile = path
		return nil
	})
	timeout := flags.Duration("timeout", 2*time.Minute, "maximum migration time")
	requireWAL := flags.Bool("require-wal", false, "verify the installed WAL admission and PostgreSQL client policy before connecting")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, usage)
		return 0
	} else if err != nil || flags.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *requireWAL {
		// The API ServiceAccount has read-only access to the single
		// installed policy. Do not even open the DSN before this succeeds.
		if err := apiconfig.WaitForKindDatabaseClients(ctx); err != nil {
			fmt.Fprintln(stderr, "Cannot confirm PostgreSQL access for the Iori migration:", err)
			return 1
		}
	}
	if err := run(ctx, *dsnFile, caFile, *timeout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, "Iori PostgreSQL migrations applied")
	return 0
}

// ServeReadiness serves only the completion signal for a migration sidecar.
func ServeReadiness(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	server := &http.Server{
		Addr:              ":18081",
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		WriteTimeout:      2 * time.Second,
		IdleTimeout:       2 * time.Second,
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func run(ctx context.Context, dsnFile, caFile string, timeout time.Duration) error {
	if dsnFile == "" || timeout <= 0 {
		return errors.New("a DSN file and a positive timeout are required")
	}
	config, err := loadMigrationDatabase(dsnFile, caFile)
	if err != nil {
		return err
	}
	config.MaxConns = 1
	config.MinConns = 0
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return errors.New("cannot initialize the migration connection")
	}
	defer pool.Close()
	if err := store.Migrate(ctx, pool); err != nil {
		// The migration driver may attach DSN information to a connection error.
		return errors.New("PostgreSQL migration failed")
	}
	return nil
}

func loadMigrationDatabase(dsnFile, caFile string) (*pgxpool.Config, error) {
	if caFile != "" {
		return (apiconfig.Database{DSNFile: dsnFile, CAFile: caFile}).Load()
	}
	// The isolated local migration fixture uses a Unix socket and a DSN
	// in its private directory. Network connections always require a CA.
	const maxLocalDSN = 16 << 10
	raw, err := trustedfile.Read(dsnFile, maxLocalDSN, false)
	if err != nil {
		return nil, errors.New("cannot read the migration DSN file")
	}
	defer clear(raw)
	dsn := bytes.TrimSpace(raw)
	if len(dsn) == 0 {
		return nil, errors.New("migration DSN file is empty")
	}
	config, err := pgxpool.ParseConfig(string(dsn))
	if err != nil {
		return nil, errors.New("invalid PostgreSQL migration configuration")
	}
	if network, _ := pgconn.NetworkAddress(config.ConnConfig.Host, config.ConnConfig.Port); network != "unix" {
		return nil, errors.New("TCP PostgreSQL migration requires --ca-file")
	}
	for _, fallback := range config.ConnConfig.Fallbacks {
		if network, _ := pgconn.NetworkAddress(fallback.Host, fallback.Port); network != "unix" {
			return nil, errors.New("TCP PostgreSQL migration requires --ca-file")
		}
	}
	return config, nil
}
