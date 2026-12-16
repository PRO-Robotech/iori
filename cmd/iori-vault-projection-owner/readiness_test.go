// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestReconcileReadinessRequiresACompletedSuccessfulPass(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "reconcile.ready")
	if err := updateReadiness(marker, nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	failed := errors.New("native projection failed")
	var reports []error
	var pass int
	err := reconcileLoop(ctx, time.Nanosecond, func(context.Context) error {
		pass++
		switch pass {
		case 1:
			requireProbe(t, marker, 1) // A prior container's marker is cleared before the first pass.
			return failed
		case 2:
			requireProbe(t, marker, 1)
			return nil
		case 3:
			requireProbe(t, marker, 0)
			return failed
		case 4:
			requireProbe(t, marker, 1)
			return nil
		default:
			requireProbe(t, marker, 0)
			cancel()
			return nil
		}
	}, func(err error) {
		requireProbe(t, marker, 1)
		reports = append(reports, err)
	}, marker, nil)
	if err != nil || pass != 5 || !slices.Equal(reports, []error{failed, failed}) {
		t.Fatalf("got %d passes, failures %v, error %v", pass, reports, err)
	}
	requireProbe(t, marker, 1)
}

func TestReconcileReadinessRejectsStaleAndInvalidMarkers(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "reconcile.ready")
	requireProbe(t, marker, 1)
	if err := updateReadiness(marker, nil); err != nil {
		t.Fatal(err)
	}
	requireProbe(t, marker, 0)
	for _, delta := range []time.Duration{-maxReconcileAge - time.Minute, time.Minute} {
		when := time.Now().Add(delta)
		if err := os.Chtimes(marker, when, when); err != nil {
			t.Fatal(err)
		}
		requireProbe(t, marker, 1)
	}
	if err := clearReadiness(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("unexpected"), 0600); err != nil {
		t.Fatal(err)
	}
	requireProbe(t, marker, 1)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other.ready")
	if err := updateReadiness(other, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, marker); err != nil {
		t.Fatal(err)
	}
	requireProbe(t, marker, 1)
	requireProbe(t, other, 2, "--max-age", "3m")
}

func requireProbe(t *testing.T, path string, want int, extra ...string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if got := probeReadiness(append([]string{"--file", path}, extra...), &stdout, &stderr); got != want {
		t.Fatalf("probe returned %d, want %d: %s", got, want, stderr.String())
	}
}
