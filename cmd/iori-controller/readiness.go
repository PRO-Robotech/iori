// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const maxDiscoveryAge = 2 * time.Minute

var errDiscoveryMarker = errors.New("could not publish assignment discovery readiness")

func probeReadiness(args []string, stdout, stderr io.Writer) int {
	const probeUsage = "usage: iori-controller readiness --file PATH [--signal discovery|installation] [--max-age DURATION]"
	flags := flag.NewFlagSet("iori-controller readiness", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("file", "", "path to the controller readiness marker")
	signal := flags.String("signal", "discovery", "kind of controller readiness")
	maxAge := flags.Duration("max-age", maxDiscoveryAge, "maximum age of the readiness marker")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, probeUsage)
		return 0
	} else if err != nil || flags.NArg() != 0 || !validReadinessPath(*path) || *maxAge <= 0 || *maxAge > maxDiscoveryAge ||
		(*signal != "discovery" && *signal != "installation") {
		fmt.Fprintln(stderr, probeUsage)
		return 2
	}
	if !recentDiscoveryReadiness(*path, *maxAge) {
		if *signal == "installation" {
			fmt.Fprintln(stderr, "controller installation is not ready")
		} else {
			fmt.Fprintln(stderr, "assignment discovery is not ready")
		}
		return 1
	}
	return 0
}

func validReadinessPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != string(filepath.Separator)
}

func recentDiscoveryReadiness(path string, maxAge time.Duration) bool {
	marker, err := os.Lstat(path)
	if err != nil || !isDiscoveryMarker(marker) {
		return false
	}
	age := time.Since(marker.ModTime())
	return age >= 0 && age < maxAge
}

func clearDiscoveryReadiness(path string) error {
	marker, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !isDiscoveryMarker(marker) {
		return errors.New("assignment discovery readiness path does not contain a valid marker")
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("could not clear assignment discovery readiness")
	}
	return nil
}

func isDiscoveryMarker(marker os.FileInfo) bool {
	return marker.Mode().IsRegular() && marker.Mode().Perm() == 0o600 && marker.Size() == 0
}

func updateLoopReadiness(ctx context.Context, discovery, installation string, discoveryErr error) error {
	if discovery != "" {
		if err := updateDiscoveryReadiness(discovery, discoveryErr); err != nil {
			return err
		}
	}
	if installation != "" && ctx.Err() == nil {
		return updateDiscoveryReadiness(installation, nil)
	}
	return nil
}

func updateDiscoveryReadiness(path string, discoveryErr error) error {
	if discoveryErr != nil {
		return clearDiscoveryReadiness(path)
	}
	next, err := os.CreateTemp(filepath.Dir(path), ".assignment-discovery-*")
	if err != nil {
		return errDiscoveryMarker
	}
	defer func() { _ = os.Remove(next.Name()) }()
	if err := next.Close(); err != nil {
		return errDiscoveryMarker
	}
	if err := os.Rename(next.Name(), path); err != nil {
		return errDiscoveryMarker
	}
	return nil
}
