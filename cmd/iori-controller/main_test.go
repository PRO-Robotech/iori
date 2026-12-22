// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/testfs"
)

func TestContinuousReconciliationStopsOnReadinessMarkerFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "discovery")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	runtimeErr := errors.New("fixture runtime failure")
	run := func(ctx context.Context, _ func(assignmentcontroller.Event), observe func(error)) error {
		observe(nil)
		if ctx.Err() == nil {
			t.Fatal("the readiness marker error did not cancel the runtime")
		}
		return runtimeErr
	}
	err := runWithReadiness(t.Context(), run, func(assignmentcontroller.Event) {}, path, "")
	if !errors.Is(err, errDiscoveryMarker) {
		t.Fatalf("continuous runtime returned %v, want discovery marker failure", err)
	}
}

func TestSeparateControllerModesUseTheirOwnConfiguration(t *testing.T) {
	path := filepath.Join(testfs.PrivateDir(t), "config.json")
	if err := os.WriteFile(path, []byte(`{"unknown":"forbidden"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"explicit reconciliation", []string{"reconcile", "--config", path}, 1, "assignment controller configuration has an unknown JSON property"},
		{"default reconciliation", []string{"--config", path}, 1, "assignment controller configuration has an unknown JSON property"},
		{"pod admission", []string{"admission", "--config", path}, 1, "launcher admission configuration has an unknown JSON property"},
		{"admission help", []string{"admission", "--help"}, 0, usage},
		{"standalone credential enrollment retired", []string{"enroll", "--config", path, "--projection", filepath.Dir(path)}, 2, usage},
		{"mode is exclusive", []string{"admission", "--config", path, "reconcile"}, 2, usage},
		{"unknown mode", []string{"serve", "--config", path}, 2, usage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := dispatch(t.Context(), tc.args, &stdout, &stderr)
			if output := stdout.String() + stderr.String(); code != tc.code || !strings.Contains(output, tc.want) {
				t.Fatalf("dispatch returned %d and %q, want %d and %q", code, output, tc.code, tc.want)
			}
		})
	}
}

func TestReconcileRejectsUnenrolledOrIncompleteDatabaseDirectory(t *testing.T) {
	for _, tc := range []struct {
		body string
		want string
	}{
		{`"databaseOrderDirectory":{}`, "requires the installed assignment database registry"},
		{`"databaseOrderDirectory":{},"accountTemplate":{"installationWorkload":{"databaseOrderRegistry":{}}}`, "invalid assignment database order directory configuration"},
	} {
		path := filepath.Join(testfs.PrivateDir(t), "controller.json")
		config := `{"version":1,"installationId":"installation","timeout":"1s","pollInterval":"1s",` + tc.body + `}`
		if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		if code := dispatch(t.Context(), []string{"reconcile", "--config", path}, &bytes.Buffer{}, &stderr); code != 1 ||
			!strings.Contains(stderr.String(), tc.want) {
			t.Fatalf("dispatch returned %d, %q, want %q", code, stderr.String(), tc.want)
		}
	}
}
