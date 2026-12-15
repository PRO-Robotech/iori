// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestDiscoveryReadinessMarkerLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.ready")
	probe := func(want int, extra ...string) {
		t.Helper()
		args := append([]string{"readiness", "--file", path}, extra...)
		var stdout, stderr bytes.Buffer
		if got := dispatch(t.Context(), args, &stdout, &stderr); got != want {
			t.Fatalf("probe returned %d with %q, want %d", got, stderr.String(), want)
		}
	}
	publish := func() {
		t.Helper()
		if err := updateDiscoveryReadiness(path, nil); err != nil {
			t.Fatal(err)
		}
	}

	probe(1)
	publish()
	probe(0)
	first, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	publish()
	second, err := os.Lstat(path)
	if err != nil || os.SameFile(first, second) {
		t.Fatalf("successful discovery did not replace the prior marker atomically: %v", err)
	}
	for _, discoveryErr := range []error{status.Error(codes.PermissionDenied, "fixture denied"), context.DeadlineExceeded} {
		if err := updateDiscoveryReadiness(path, discoveryErr); err != nil {
			t.Fatal(err)
		}
		probe(1)
		publish()
		probe(0)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "targets.ready" {
		t.Fatalf("discovery left temporary markers: %v, %v", entries, err)
	}
	for _, offset := range []time.Duration{-3 * time.Minute, time.Minute} {
		changed := time.Now().Add(offset)
		if err := os.Chtimes(path, changed, changed); err != nil {
			t.Fatal(err)
		}
		probe(1)
	}
	probe(2, "--max-age", "3m")
}

func TestControllerClearsDiscoveryReadinessBeforeStartup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.ready")
	if err := updateDiscoveryReadiness(path, nil); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "absent-config.json")
	var stdout, stderr bytes.Buffer
	if code := dispatch(t.Context(), []string{"reconcile", "--config", missing}, &stdout, &stderr); code != 1 ||
		!recentDiscoveryReadiness(path, maxDiscoveryAge) {
		t.Fatalf("ordinary startup without a marker flag changed readiness: %d, %s", code, stderr.String())
	}
	stderr.Reset()
	if code := dispatch(t.Context(), []string{"reconcile", "--config", missing, "--readiness-file", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("invalid startup configuration returned %d, %s", code, stderr.String())
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restart retained the previous marker: %v", err)
	}
}

func TestInstallationReadinessDoesNotPublishDiscovery(t *testing.T) {
	dir := t.TempDir()
	discovery := filepath.Join(dir, "targets.ready")
	installation := filepath.Join(dir, "installation.ready")
	if err := updateLoopReadiness(t.Context(), discovery, installation, status.Error(codes.Unauthenticated, "API not enrolled")); err != nil {
		t.Fatal(err)
	}
	if !recentDiscoveryReadiness(installation, maxDiscoveryAge) || recentDiscoveryReadiness(discovery, maxDiscoveryAge) {
		t.Fatal("completed retry loop must not publish successful discovery")
	}
	var stdout, stderr bytes.Buffer
	missing := filepath.Join(dir, "absent-config.json")
	if code := dispatch(t.Context(), []string{"reconcile", "--config", missing,
		"--readiness-file", discovery, "--install-readiness-file", installation}, &stdout, &stderr); code != 1 {
		t.Fatalf("invalid configuration returned %d, %s", code, stderr.String())
	}
	if recentDiscoveryReadiness(installation, maxDiscoveryAge) || recentDiscoveryReadiness(discovery, maxDiscoveryAge) {
		t.Fatal("failed startup retained a readiness marker")
	}
}
