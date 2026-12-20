// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestSpecExportPreservesTheDeclarationAndTheApplyBase(t *testing.T) {
	dir := protectedFixtureDir(t)
	current := proto.CloneOf(copySpecFixture(t).Spec)
	current.SchemaVersion = "2"
	current.DatabaseRequests = []*ioriv1.DatabaseRequest{{Id: "orders", Class: "postgres-small"}}
	current.Components[0].Suspended = true
	current.Components[0].Args = &ioriv1.StringValues{}
	declaration, err := spec.NormalizeV1(current, spec.Version4)
	if err != nil {
		t.Fatal(err)
	}
	legacy := copySpecFixture(t)
	const writePrecondition = "hidden-export-precondition"
	var revision atomic.Int32
	revision.Store(7)
	var currentReads, historicalReads atomic.Int32
	configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Idempotency-Key") != "" {
			t.Error("export or a stale apply attempted a request other than an exact authorized read")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case copyTargetPath:
			currentReads.Add(1)
			view := fmt.Sprintf(`{"environment":{"accountId":"account","projectId":%q,"applicationId":%q,"id":%q,"registration":"confirmed"},"specState":"present","writePrecondition":%q,"current":%s}`,
				reservationProject, reservationApp, reservationEnv, writePrecondition, exportFixtureSnapshot(int(revision.Load()), spec.Version4, declaration))
			_, _ = fmt.Fprint(w, view)
		case copyTargetPath + "/specRevisions/3":
			historicalReads.Add(1)
			_, _ = fmt.Fprint(w, copyFixtureSnapshot(3, legacy))
		default:
			t.Error("unexpected declaration or environment request")
			w.WriteHeader(http.StatusNotFound)
		}
	})

	path := filepath.Join(dir, "current.json")
	assertExport := func(code int, args ...string) (string, string) {
		t.Helper()
		var out, diag bytes.Buffer
		got := run(t.Context(), args, &out, &diag)
		if got != code {
			t.Fatalf("spec or conditional apply exited %d, want %d, diagnostics %s", got, code, &diag)
		}
		for _, forbidden := range []string{writePrecondition, copyPrivateArg} {
			if strings.Contains(diag.String(), forbidden) || forbidden == writePrecondition && strings.Contains(out.String(), forbidden) {
				t.Fatal("environment or declaration details leaked into diagnostics")
			}
		}
		return out.String(), diag.String()
	}
	for range 2 {
		out, diag := assertExport(0, "spec", "export", "env/"+reservationEnv, "--out-file", path)
		if out != "" || !strings.Contains(diag, "env/"+reservationEnv+" revision 7") || !strings.Contains(diag, "--if-revision 7") {
			t.Fatal("the private export did not report its exact current base")
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("export did not result in a private file")
	}
	saved, err := readSpec(path)
	if err != nil || !proto.Equal(saved, declaration.Spec) {
		t.Fatal("apply cannot read the exported saved declaration, including the order, suspended state and explicit empty args")
	}
	historical, diag := assertExport(0, "spec", "export", "--env", "env/"+reservationEnv, "--revision", "revision/3", "-o", "json")
	legacyRead := new(ioriv1.ApplicationSpec)
	if err := protojson.Unmarshal([]byte(historical), legacyRead); err != nil || !proto.Equal(legacyRead, legacy.Spec) ||
		!strings.Contains(diag, "revision 3") || strings.Contains(diag, "--if-revision") {
		t.Fatal("the historical export changed the saved declaration or presented it as the current base")
	}

	revision.Store(8)
	out, diag := assertExport(6, "apply", "env/"+reservationEnv, "-f", path, "--if-revision", "7",
		"--intent-file", filepath.Join(dir, "stale-update.json"))
	if out != "" || !strings.Contains(diag, "no longer has the revision") {
		t.Fatal("an application update ignored the exact revision reported by export")
	}
	if got := currentReads.Load(); got != 3 || historicalReads.Load() != 1 {
		t.Fatalf("unexpected export or stale-apply reads: current=%d historical=%d", got, historicalReads.Load())
	}
}

func TestSpecExportRejectsUnavailableOrInconsistentSnapshots(t *testing.T) {
	dir := protectedFixtureDir(t)
	normalized := copySpecFixture(t)
	snapshot := copyFixtureSnapshot(7, normalized)
	badDigest := strings.Replace(snapshot, normalized.Digest, "sha256:"+strings.Repeat("b", 64), 1)
	noncanonical := strings.Replace(snapshot, `"replicas":3`, `"replicas":0`, 1)
	if noncanonical == snapshot {
		t.Fatal("fixture did not alter the saved declaration")
	}
	env := fmt.Sprintf(`{"accountId":"account","projectId":%q,"applicationId":%q,"id":%q,"name":"export-test","createdAt":%q,"registration":"confirmed"}`,
		reservationProject, reservationApp, reservationEnv, copyTestTimestamp)
	for _, tc := range []struct {
		name, reply, want string
		code              int
	}{
		{"metadata-only", `{"environment":` + env + `,"specState":"restricted"}`, "only see environment metadata", 4},
		{"absent", `{"environment":` + env + `,"specState":"absent","writePrecondition":"opaque-export-precondition"}`, "No declaration is available", 5},
		{"digest", `{"environment":` + env + `,"specState":"present","writePrecondition":"opaque-export-precondition","current":` + badDigest + `}`, "cannot verify the saved Iori declaration", 1},
		{"declaration", `{"environment":` + env + `,"specState":"present","writePrecondition":"opaque-export-precondition","current":` + noncanonical + `}`, "cannot verify the saved Iori declaration", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			local := filepath.Join(dir, tc.name)
			configureVaultWriteCLI(t, local, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != copyTargetPath {
					t.Error("a refused current export attempted another route")
				}
				_, _ = fmt.Fprint(w, tc.reply)
			})
			path := filepath.Join(local, "out.json")
			var out, diag bytes.Buffer
			if code := run(t.Context(), []string{"spec", "export", "env/" + reservationEnv, "--out-file", path}, &out, &diag); code != tc.code ||
				out.Len() != 0 || !strings.Contains(diag.String(), tc.want) || calls.Load() != 1 {
				t.Fatalf("unexpected refused export result, code=%d diagnostics=%s", code, &diag)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("a refused export saved a file")
			}
		})
	}
}

func TestSpecExportKeepsAnExistingFileAndTheAttachedWorkspace(t *testing.T) {
	dir := protectedFixtureDir(t)
	existing := filepath.Join(dir, "existing.json")
	writeFixture(t, existing, []byte("keep this file"))
	legacy := copySpecFixture(t)
	var reads atomic.Int32
	configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != copyTargetPath+"/specRevisions/3" {
			t.Error("unexpected private export request")
		}
		_, _ = fmt.Fprint(w, copyFixtureSnapshot(3, legacy))
	})
	args := []string{"spec", "export", "env/" + reservationEnv, "--revision", "3", "--out-file", existing}
	var out, diag bytes.Buffer
	if code := run(t.Context(), args, &out, &diag); code != 2 ||
		!strings.Contains(diag.String(), "already exists with different contents or protections") || out.Len() != 0 {
		t.Fatalf("unexpected occupied destination result: code=%d diagnostics=%s", code, &diag)
	}
	data, err := os.ReadFile(existing)
	if err != nil || string(data) != "keep this file" {
		t.Fatal("export modified an unrelated file")
	}
	t.Setenv("IORI_PROFILE", "default")
	attached := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, filepath.Join(dir, "console"))
	diag.Reset()
	if code := runAttachedAdminCommand(attached, args, &out, &diag); code != 2 ||
		!strings.Contains(diag.String(), "files in the current session only") || reads.Load() != 1 {
		t.Fatal("attached export accepted a destination outside the private workspace")
	}
}

func TestSpecExportRejectsAmbiguousArguments(t *testing.T) {
	for _, line := range []string{
		"spec export",
		"spec export env/" + reservationEnv + " --env " + reservationEnv,
		"spec export --env env/",
		"spec export app/" + reservationApp,
		"spec export env/" + reservationEnv + " --revision 0",
		"spec export env/" + reservationEnv + " --revision 07",
		"spec export env/" + reservationEnv + " --out-file=",
		"spec export env/" + reservationEnv + " -o wide",
	} {
		if _, err := parseCommand(strings.Fields(line)); err == nil {
			t.Errorf("accepted invalid declaration export arguments: %s", line)
		}
	}
}

func exportFixtureSnapshot(revision int, rules int64, declaration spec.Normalized) string {
	return fmt.Sprintf(`{"revision":"%d","normalizationVersion":"%d","createdAt":%q,"specDigest":%q,"spec":%s}`,
		revision, rules, copyTestTimestamp, declaration.Digest, declaration.JSON)
}
