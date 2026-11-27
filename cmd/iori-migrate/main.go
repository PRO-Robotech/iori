// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/store"
)

func main() {
	dsnFile := flag.String("dsn-file", "", "path to the migration role PostgreSQL DSN file")
	timeout := flag.Duration("timeout", 2*time.Minute, "maximum migration time")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *dsnFile, *timeout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Iori PostgreSQL migrations applied")
}

func run(ctx context.Context, dsnFile string, timeout time.Duration) error {
	if dsnFile == "" || timeout <= 0 {
		return errors.New("a DSN file and a positive timeout are required")
	}
	data, err := os.ReadFile(dsnFile)
	if err != nil {
		return errors.New("cannot read the migration DSN file")
	}
	dsn := strings.TrimSpace(string(data))
	if dsn == "" {
		return errors.New("migration DSN file is empty")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("invalid PostgreSQL migration configuration")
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
