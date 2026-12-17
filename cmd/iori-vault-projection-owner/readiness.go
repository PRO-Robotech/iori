// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const maxReconcileAge = 2 * time.Minute

var errReadinessPublish = errors.New("could not publish Vault projection reconciliation readiness")

func probeReadiness(args []string, stdout, stderr io.Writer) int {
	const usage = "usage: iori-vault-projection-owner readiness --file PATH [--max-age DURATION]"
	flags := flag.NewFlagSet("iori-vault-projection-owner readiness", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("file", "", "path to the last successful reconciliation marker")
	maxAge := flags.Duration("max-age", maxReconcileAge, "maximum age of the successful reconciliation marker")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, usage)
		return 0
	} else if err != nil || flags.NArg() != 0 || !validReadinessPath(*path) || *maxAge <= 0 || *maxAge > maxReconcileAge {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	marker, err := os.Lstat(*path)
	if err == nil && isReadinessMarker(marker) {
		age := time.Since(marker.ModTime())
		if age >= 0 && age < *maxAge {
			return 0
		}
	}
	fmt.Fprintln(stderr, "Vault projection has no recent successful reconciliation")
	return 1
}

func validReadinessPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != string(filepath.Separator)
}

func isReadinessMarker(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm() == 0o600 && info.Size() == 0
}

func clearReadiness(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !isReadinessMarker(info) {
		return errors.New("Vault projection readiness path does not contain a valid marker")
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("could not clear Vault projection reconciliation readiness")
	}
	return nil
}

func updateReadiness(path string, reconcileErr error) error {
	if reconcileErr != nil {
		return clearReadiness(path)
	}
	return publishReadiness(path, time.Now())
}

func publishReadiness(path string, completedAt time.Time) error {
	marker, err := os.CreateTemp(filepath.Dir(path), ".acl-reconcile-*")
	if err != nil {
		return errReadinessPublish
	}
	defer func() { _ = os.Remove(marker.Name()) }()
	if err := marker.Close(); err != nil {
		return errReadinessPublish
	}
	if err := os.Chtimes(marker.Name(), completedAt, completedAt); err != nil {
		return errReadinessPublish
	}
	if err := os.Rename(marker.Name(), path); err != nil {
		return errReadinessPublish
	}
	return nil
}
