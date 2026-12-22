// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	copySourceEnv     = "ien-aaaaaaaaaaaaaaaaa"
	copySourceApp     = "iap-aaaaaaaaaaaaaaaaa"
	copySourcePath    = "/iori/v1/environments/" + copySourceEnv
	copyTargetPath    = "/iori/v1/environments/" + reservationEnv
	copyPrivateArg    = "synthetic-private-argument"
	copyTestTimestamp = "2026-11-28T00:00:00Z"
)

func copySpecFixture(t *testing.T) spec.Normalized {
	t.Helper()
	declaration, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: "web", Kind: "web", Replicas: proto.Int32(3), Image: "registry.example/copy@sha256:" + strings.Repeat("a", 64),
		ContainerPort: proto.Int32(8080), ReadinessProbe: &ioriv1.Probe{Port: 8080, Path: "/ready"},
		Command: &ioriv1.StringValues{Values: []string{"/usr/bin/server"}}, Args: &ioriv1.StringValues{Values: []string{copyPrivateArg}},
	}}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	return declaration
}

func copyFixtureSnapshot(revision int, declaration spec.Normalized) string {
	return fmt.Sprintf(`{"revision":%q,"normalizationVersion":"3","createdAt":%q,"specDigest":%q,"spec":%s}`,
		strconv.Itoa(revision), copyTestTimestamp, declaration.Digest, declaration.JSON)
}

func copyFixtureSourceMetadata(app string) string {
	return fmt.Sprintf(`{"environment":{"id":%q,"accountId":"account","projectId":%q,"applicationId":%q,"name":"origin","registration":"confirmed","createdAt":%q},"specState":"restricted"}`,
		copySourceEnv, reservationProject, app, copyTestTimestamp)
}

func executeCopyTestCommand(t *testing.T, code int, args ...string) (string, string) {
	t.Helper()
	var out, stderr bytes.Buffer
	if actual := run(t.Context(), args, &out, &stderr); actual != code {
		t.Fatalf("%v exited %d, want %d, diagnostics %q", args, actual, code, &stderr)
	}
	if strings.Contains(out.String(), copyPrivateArg) || strings.Contains(stderr.String(), copyPrivateArg) {
		t.Fatal("the copied private argument escaped to command diagnostics")
	}
	return out.String(), stderr.String()
}

func TestCopyCLIReserveEnvironmentRecoversTheOriginalRequest(t *testing.T) {
	t.Run("lost-response", func(t *testing.T) { testCopyReservationResume(t, true) })
	t.Run("journal-write-failed", func(t *testing.T) { testCopyReservationResume(t, false) })
}

func testCopyReservationResume(t *testing.T, loseResponse bool) {
	t.Helper()
	dir := protectedFixtureDir(t)
	intent := filepath.Join(dir, "copy-reservation.json")
	declaration := copySpecFixture(t)
	operation := ids.NewID("ior")
	var mu sync.Mutex
	var requestBody, requestKey string
	var posts, sourceReads int
	configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET " + copySourcePath:
			fmt.Fprint(w, copyFixtureSourceMetadata(copySourceApp))
		case "GET " + copySourcePath + "/specRevisions/5":
			sourceReads++
			fmt.Fprint(w, copyFixtureSnapshot(5, declaration))
		case "POST /iori/v1/environments":
			posts++
			body, err := io.ReadAll(r.Body)
			key := r.Header.Get("Idempotency-Key")
			if err != nil || key == "" || string(body) != `{"applicationId":"`+reservationApp+`","name":"independent"}` {
				t.Error("the reservation contains fields outside the destination identity")
			}
			if posts == 1 {
				requestBody, requestKey = string(body), key
				if loseResponse {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("cannot simulate a lost reservation response")
						return
					}
					_ = conn.Close()
					return
				}
				raw, err := os.ReadFile(intent)
				if err != nil || os.WriteFile(intent, append(raw, ' '), 0600) != nil {
					t.Error("could not simulate a competing local journal change")
				}
			}
			if string(body) != requestBody || key != requestKey {
				t.Error("resume changed the original request body or idempotency key")
			}
			fmt.Fprint(w, reservationOperation("env", operation, reservationProject, reservationApp, "fixture-user"))
		default:
			t.Errorf("unexpected copy request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	args := []string{"copy", "env/" + copySourceEnv, "--revision", "revision/5", "--to", "app/" + reservationApp,
		"--name", "independent", "--intent-file", intent, "--reserve-only", "-o", "json"}
	if loseResponse {
		out, _ := executeCopyTestCommand(t, 10, args...)
		if out != "" {
			t.Fatal("reservation without a receipt reported success")
		}
	} else {
		out, _ := executeCopyTestCommand(t, 1, args...)
		if !strings.Contains(out, operation) || !strings.Contains(out, reservationEnv) {
			t.Fatal("a failed local receipt save discarded the verified allocation")
		}
	}
	out, _ := executeCopyTestCommand(t, 0, "resume", "--intent-file", intent)
	mu.Lock()
	defer mu.Unlock()
	if posts != 2 || sourceReads != 1 || !strings.Contains(out, operation) || !strings.Contains(out, reservationEnv) {
		t.Fatal("recovery did not reuse the original reservation and allocated address")
	}
}

func TestCopyCLIAppUsesTheSelectedEnvironmentAndReportsNameConflicts(t *testing.T) {
	dir := protectedFixtureDir(t)
	declaration := copySpecFixture(t)
	var mu sync.Mutex
	foreign, conflict, badDigest := true, false, false
	var posts, revisionReads int
	configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET " + copySourcePath:
			app := copySourceApp
			if foreign {
				app = reservationApp
			}
			fmt.Fprint(w, copyFixtureSourceMetadata(app))
		case "GET /iori/v1/applications/" + copySourceApp:
			fmt.Fprintf(w, `{"id":%q,"accountId":"account","projectId":%q,"name":"origin-app","registration":"confirmed","createdAt":%q}`,
				copySourceApp, reservationProject, copyTestTimestamp)
		case "GET " + copySourcePath + "/specRevisions/5":
			revisionReads++
			snapshot := declaration
			if badDigest {
				snapshot.Digest = "sha256:" + strings.Repeat("b", 64)
			}
			fmt.Fprint(w, copyFixtureSnapshot(5, snapshot))
		case "POST /iori/v1/applications":
			posts++
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != `{"initialEnvironmentName":"origin","name":"independent","projectId":"`+reservationProject+`"}` {
				t.Error("application reservation did not use the selected environment name and explicit destination project")
			}
			if conflict {
				w.WriteHeader(http.StatusConflict)
				fmt.Fprint(w, `{"code":6,"message":"resource name is already in use","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"NAME_CONFLICT","domain":"iori.kacho.cloud"}]}`)
				return
			}
			fmt.Fprint(w, reservationOperation("app", ids.NewID("ior"), reservationProject, reservationApp, "fixture-user"))
		default:
			t.Errorf("unexpected copy request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	args := []string{"copy", "app/" + copySourceApp, "--from-env", "env/" + copySourceEnv, "--revision", "5",
		"--to", "project/" + reservationProject, "--name", "independent", "--reserve-only", "-o", "json"}
	_, diag := executeCopyTestCommand(t, 2, append(args, "--intent-file", filepath.Join(dir, "foreign.json"))...)
	if !strings.Contains(diag, "of the source application") {
		t.Fatal("missing source lineage diagnostic")
	}
	mu.Lock()
	if revisionReads != 0 || posts != 0 {
		t.Error("copy read another application's declaration or wrote a destination")
	}
	foreign, badDigest = false, true
	mu.Unlock()
	_, diag = executeCopyTestCommand(t, 2, append(args, "--intent-file", filepath.Join(dir, "invalid-digest.json"))...)
	if !strings.Contains(diag, "digest could not be verified") {
		t.Fatal("missing invalid snapshot diagnostic")
	}
	mu.Lock()
	badDigest, conflict = false, true
	mu.Unlock()
	conflictPath := filepath.Join(dir, "conflict.json")
	out, diag := executeCopyTestCommand(t, 6, append(args, "--intent-file", conflictPath)...)
	if out != "" || !strings.Contains(diag, "resume with the original intent") || !strings.Contains(diag, "Keep the same name") {
		t.Fatal("a name conflict reused an existing destination or lacked a next step")
	}
	executeCopyTestCommand(t, 6, "resume", "--intent-file", conflictPath)
	mu.Lock()
	conflict = false
	mu.Unlock()
	out, _ = executeCopyTestCommand(t, 0, append(args, "--intent-file", filepath.Join(dir, "new-copy.json"))...)
	var report copyReport
	if json.Unmarshal([]byte(out), &report) != nil || report.Phase != "reserved" || report.Source.ApplicationID != copySourceApp ||
		report.Destination.ApplicationID != reservationApp || report.Destination.EnvironmentID != reservationEnv ||
		report.SourceRevision != 5 || report.ReservationOperationID == "" {
		t.Fatal("the copy result did not identify the exact source and the new reservation")
	}
	mu.Lock()
	defer mu.Unlock()
	if posts != 2 || revisionReads != 3 {
		t.Fatal("failed copy retried a terminal conflict or reserved an unverified source")
	}
}

func TestCopyCLIPreparesPrivateSpecAndDeploysOnlyInitialRevision(t *testing.T) {
	dir := protectedFixtureDir(t)
	outPath := filepath.Join(dir, "copied.json")
	declaration := copySpecFixture(t)
	operation := ids.NewID("ior")
	const precondition = "copy-frozen-empty-token"
	address := fmt.Sprintf(`{"accountId":"account","projectId":%q,"applicationId":%q,"environmentId":%q}`, reservationProject, reservationApp, reservationEnv)
	var mu sync.Mutex
	var validations, writes, statusReads int
	configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET " + copySourcePath:
			fmt.Fprint(w, copyFixtureSourceMetadata(reservationApp))
		case "GET " + copySourcePath + "/specRevisions/5":
			fmt.Fprint(w, copyFixtureSnapshot(5, declaration))
		case "GET " + copyTargetPath:
			if writes == 0 {
				fmt.Fprintf(w, `{"environment":{"accountId":"account","projectId":%q,"applicationId":%q,"id":%q,"registration":"confirmed"},"specState":"absent","writePrecondition":%q}`,
					reservationProject, reservationApp, reservationEnv, precondition)
			} else {
				fmt.Fprintf(w, `{"environment":{"accountId":"account","projectId":%q,"applicationId":%q,"id":%q,"registration":"confirmed"},"specState":"present","writePrecondition":"copy-deployed-token","current":%s}`,
					reservationProject, reservationApp, reservationEnv, copyFixtureSnapshot(1, declaration))
			}
		case "POST " + copyTargetPath + ":validateSpec":
			validations++
			body, err := io.ReadAll(r.Body)
			actual := new(ioriv1.ApplicationSpec)
			if err != nil || protojson.Unmarshal(body, actual) != nil || !proto.Equal(actual, declaration.Spec) || r.Header.Get("Idempotency-Key") != "" {
				t.Error("copy validation did not use the expected portable declaration on the exact destination")
			}
			fmt.Fprintf(w, `{"valid":true,"normalizationVersion":"3","spec":%s}`, declaration.JSON)
		case "POST " + copyTargetPath + ":replaceSpec":
			writes++
			wantPrecondition := precondition
			if writes == 2 {
				wantPrecondition = "copy-deployed-token"
			}
			body, err := io.ReadAll(r.Body)
			actual := new(ioriv1.ReplaceSpecInput)
			if err != nil || protojson.Unmarshal(body, actual) != nil || actual.GetWritePrecondition() != wantPrecondition ||
				!proto.Equal(actual.GetSpec(), declaration.Spec) || r.Header.Get("Idempotency-Key") == "" {
				t.Error("deployment did not preserve the validated copy and the selected precondition")
			}
			fmt.Fprintf(w, `{"id":%q,"done":true,"createdAt":%q,"modifiedAt":%q,"response":{"@type":"type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt","address":%s,"committedAt":%q,"revision":"%d","result":"saved"}}`,
				operation, copyTestTimestamp, copyTestTimestamp, address, copyTestTimestamp, writes)
		case "GET " + copyTargetPath + "/status?revision=1":
			statusReads++
			fmt.Fprint(w, workloadStateStatusFixture(address, 1, "ready", "sha256:"+strings.Repeat("a", 64)))
		default:
			t.Errorf("unexpected copy request %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
		}
	})
	args := []string{"copy", "env/" + copySourceEnv, "--revision", "5", "--into", "env/" + reservationEnv,
		"--reuse-image", "--copy-command", "--out-file", outPath, "-o", "json"}
	for range 2 {
		out, _ := executeCopyTestCommand(t, 0, args...)
		if !strings.Contains(out, `"phase":"prepared"`) {
			t.Fatal("copy preparation did not return a usable recipe")
		}
	}
	file, readErr := os.ReadFile(outPath)
	info, statErr := os.Stat(outPath)
	if readErr != nil || statErr != nil || info.Mode().Perm() != 0600 || !bytes.Contains(file, []byte(copyPrivateArg)) {
		t.Fatal("copy did not keep the explicitly selected arguments in a private declaration")
	}
	deploy := []string{"deploy", "--env", "env/" + reservationEnv, "--spec", outPath, "--wait", "--if-empty", "--intent-file"}
	out, _ := executeCopyTestCommand(t, 0, append(deploy, filepath.Join(dir, "initial-deploy.json"))...)
	if !strings.Contains(out, operation) || !strings.Contains(out, `"result":"ready"`) {
		t.Fatal("copy deployment did not confirm readiness for the exact new revision")
	}
	_, diag := executeCopyTestCommand(t, 6, append(deploy, filepath.Join(dir, "new-intent.json"))...)
	if !strings.Contains(diag, "already has a revision") {
		t.Fatal("first-deploy conflict lacked a usable explanation")
	}
	_, diag = executeCopyTestCommand(t, 6, append(args, "--if-revision", "2")...)
	if !strings.Contains(diag, "no longer has the revision") {
		t.Fatal("copy did not detect a stale destination base")
	}
	out, _ = executeCopyTestCommand(t, 0, append(args, "--if-revision", "1")...)
	if !strings.Contains(out, `"destinationBaseRevision":1`) {
		t.Fatal("copy did not report the explicitly checked destination base")
	}
	executeCopyTestCommand(t, 6, "deploy", "--env", reservationEnv, "--spec", outPath,
		"--if-revision", "2", "--intent-file", filepath.Join(dir, "stale.json"))
	executeCopyTestCommand(t, 0, "deploy", "--env", reservationEnv, "--spec", outPath,
		"--if-revision", "1", "--intent-file", filepath.Join(dir, "staged-copy.json"))
	mu.Lock()
	defer mu.Unlock()
	if validations != 3 || writes != 2 || statusReads != 1 {
		t.Fatal("copy validated a wrong target or changed a revision without its exact precondition")
	}
}

func TestCopyCLIAdminKeepsFilesInTheSession(t *testing.T) {
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, protectedFixtureDir(t))
	t.Setenv("IORI_PROFILE", "default")
	var out, stderr bytes.Buffer
	if code := runAttachedAdminCommand(ctx, []string{"copy", "--help"}, &out, &stderr); code != 0 ||
		!strings.Contains(out.String(), "copy env/SOURCE") || !strings.Contains(out.String(), "--connections FILE") {
		t.Fatal("admin copy help is missing the shared command syntax")
	}
	if code := runAttachedAdminCommand(ctx, []string{"copy", "env/" + copySourceEnv, "--into", "env/" + reservationEnv,
		"--revision", "5", "--out-file", "private.json", "--connections", "../other-session.yaml"}, &out, &stderr); code != 2 ||
		!strings.Contains(stderr.String(), "current session only") || strings.Contains(stderr.String(), "other-session") {
		t.Fatal("attached console did not enforce its file scope before copying")
	}
}

func TestCopyCLIRecoveryGuidanceUsesTheDestinationAndOriginalRevision(t *testing.T) {
	cmd := command{output: "table", outFile: "copied.json"}
	report := copyReport{
		Source: cliintent.Target{EnvironmentID: copySourceEnv}, SourceRevision: 5,
		Destination: cliintent.Target{EnvironmentID: reservationEnv}, ReservationOperationID: ids.NewID("ior"),
	}
	for phase, want := range map[string]string{
		"reserved":   "Grant access for this destination reservation, then run resume --operation " + report.ReservationOperationID,
		"registered": "copy env/" + copySourceEnv + " --revision 5 --into env/" + reservationEnv + " --out-file PATH",
		"prepared":   "deploy --env env/" + reservationEnv + " --spec copied.json --if-empty --wait",
	} {
		report.Phase = phase
		var out bytes.Buffer
		if err := writeCopyReport(t.Context(), &out, cmd, report); err != nil || !strings.Contains(out.String(), want) {
			t.Errorf("missing exact %s continuation: %v", phase, err)
		}
	}
	report.saveJobBeforeAssignment = true
	report.Phase = "prepared"
	var out bytes.Buffer
	if err := writeCopyReport(t.Context(), &out, cmd, report); err != nil {
		t.Fatal(err)
	}
	deploy := strings.Index(out.String(), "deploy --env env/"+reservationEnv+" --spec copied.json --if-empty\n")
	assign := strings.Index(out.String(), "env assign --env env/"+reservationEnv+" --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --expected-spec-revision 1")
	watch := strings.Index(out.String(), "status env/"+reservationEnv+" --revision 1 --watch")
	if deploy < 0 || assign <= deploy || watch <= assign {
		t.Fatalf("the first Job must be saved before assignment and status watch: %q", &out)
	}
}

const (
	copySourceDatabaseEnv  = "ien-bbbbbbbbbbbbbbbbb"
	copyTargetDatabaseEnv  = "ien-ccccccccccccccccc"
	copySourceDatabase     = "original-postgres"
	copyTargetDatabase     = "independent-postgres"
	copySourceRegistration = "initial-1796389931234567"
	copyTargetRegistration = "initial-1796389931234568"
)

func copyMigrationFixture(t *testing.T) spec.Normalized {
	t.Helper()
	history, err := spec.NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{{
		ComponentId: "migrate", Kind: "job", Image: "registry.example/copy@sha256:" + strings.Repeat("a", 64),
		RunKey: proto.String("original-run"), Args: &ioriv1.StringValues{Values: []string{copyPrivateArg}},
		DatabaseMigration: &ioriv1.JobDatabaseMigration{
			EnvironmentId: copySourceDatabaseEnv, RequestId: copySourceDatabase, RegisteredVersion: copySourceRegistration,
		},
	}}}, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	return history
}

func copyMigrationConnections(t *testing.T, path, environment, request, version, runKey string) {
	t.Helper()
	writeFixture(t, path, fmt.Appendf(nil, `{"components":[{"componentId":"migrate","runKey":%q,"databaseMigration":{"environmentId":%q,"requestId":%q,"registeredVersion":%q}}]}`,
		runKey, environment, request, version))
}

func TestCopyCLIMigrationValidatesOnlyTheExplicitDestination(t *testing.T) {
	dir := protectedFixtureDir(t)
	source := copyMigrationFixture(t)
	target := proto.CloneOf(source.Spec)
	target.Components[0].RunKey = proto.String("independent-run")
	target.Components[0].DatabaseMigration = &ioriv1.JobDatabaseMigration{
		EnvironmentId: copyTargetDatabaseEnv, RequestId: copyTargetDatabase, RegisteredVersion: copyTargetRegistration,
	}
	normalized, err := spec.NormalizeV1(target, spec.Version3)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var validations int
	configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET " + copySourcePath:
			fmt.Fprint(w, copyFixtureSourceMetadata(reservationApp))
		case "GET " + copySourcePath + "/specRevisions/5":
			fmt.Fprint(w, copyFixtureSnapshot(5, source))
		case "POST /iori/v1/environments":
			fmt.Fprint(w, reservationOperation("env", ids.NewID("ior"), reservationProject, reservationApp, "fixture-user"))
		case "GET " + copyTargetPath:
			fmt.Fprintf(w, `{"environment":{"accountId":"account","projectId":%q,"applicationId":%q,"id":%q,"registration":"confirmed"},"specState":"absent","writePrecondition":"copy-frozen-empty-token"}`,
				reservationProject, reservationApp, reservationEnv)
		case "POST " + copyTargetPath + ":validateSpec":
			validations++
			body, err := io.ReadAll(r.Body)
			actual := new(ioriv1.ApplicationSpec)
			if err != nil || protojson.Unmarshal(body, actual) != nil || !proto.Equal(actual, normalized.Spec) || r.Header.Get("Idempotency-Key") != "" {
				t.Error("copy did not validate only the explicit normalized migration declaration")
			}
			fmt.Fprintf(w, `{"valid":true,"normalizationVersion":"3","spec":%s}`, normalized.JSON)
		default:
			t.Errorf("unexpected migration copy request %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusNotFound)
		}
	})
	checkPrivateOutput := func(out, diag string) {
		t.Helper()
		for _, value := range []string{copySourceDatabaseEnv, copyTargetDatabaseEnv, copySourceDatabase, copyTargetDatabase,
			copySourceRegistration, copyTargetRegistration, "original-run", "independent-run"} {
			if strings.Contains(out, value) || strings.Contains(diag, value) {
				t.Fatal("the report or diagnostic exposed migration inputs")
			}
		}
	}
	reserve := []string{"copy", "env/" + copySourceEnv, "--revision", "5", "--to", "app/" + reservationApp,
		"--name", "independent", "--reserve-only"}
	out, diag := executeCopyTestCommand(t, 0, append(reserve, "--intent-file", filepath.Join(dir, "reservation.json"))...)
	checkPrivateOutput(out, diag)
	if !strings.Contains(out, "explicit databaseMigration") || !strings.Contains(out, "--connections") || !strings.Contains(out, "new Job run key") {
		t.Fatal("migration copy reservation did not report the required independent choices")
	}
	out, diag = executeCopyTestCommand(t, 0, append(reserve, "--intent-file", filepath.Join(dir, "reservation-json.json"), "-o", "json")...)
	checkPrivateOutput(out, diag)
	if !strings.Contains(out, `"databaseMigration":true`) {
		t.Fatal("migration copy reservation omitted the machine-readable requirement")
	}

	outPath, connections := filepath.Join(dir, "copied.json"), filepath.Join(dir, "connections.json")
	args := []string{"copy", "env/" + copySourceEnv, "--revision", "5", "--into", "env/" + reservationEnv,
		"--reuse-image", "--copy-command", "--out-file", outPath}
	out, diag = executeCopyTestCommand(t, 2, args...)
	checkPrivateOutput(out, diag)
	if !strings.Contains(diag, "explicit destination databaseMigration") {
		t.Fatal("migration copy accepted an omitted destination")
	}
	args = append(args, "--connections", connections)
	for _, tc := range []struct{ env, request, diagnostic string }{
		{copySourceDatabaseEnv, copySourceDatabase, "different database order"},
		{reservationEnv, copyTargetDatabase, "separate database environment"},
	} {
		copyMigrationConnections(t, connections, tc.env, tc.request, copyTargetRegistration, "independent-run")
		out, diag = executeCopyTestCommand(t, 2, args...)
		checkPrivateOutput(out, diag)
		if !strings.Contains(diag, tc.diagnostic) {
			t.Errorf("missing diagnostic %q", tc.diagnostic)
		}
	}
	if _, err := os.Stat(outPath); !os.IsNotExist(err) {
		t.Fatal("an invalid migration copy produced a declaration file")
	}
	copyMigrationConnections(t, connections, copyTargetDatabaseEnv, copyTargetDatabase, copyTargetRegistration, "independent-run")
	out, diag = executeCopyTestCommand(t, 0, args...)
	checkPrivateOutput(out, diag)
	if !strings.Contains(out, "database owner") || !strings.Contains(out, "database migration preview --env env/"+reservationEnv) ||
		strings.Contains(out, "--wait") {
		t.Fatal("the prepared copy did not guide the operator to save, assign and approve the Job")
	}
	out, diag = executeCopyTestCommand(t, 0, append(args, "-o", "json")...)
	checkPrivateOutput(out, diag)
	if !strings.Contains(out, `"databaseMigration":true`) || !strings.Contains(out, `"phase":"prepared"`) {
		t.Fatal("the prepared migration copy did not report its phase")
	}
	got, err := readSpec(outPath)
	if err != nil || !proto.Equal(got, normalized.Spec) {
		t.Fatal("the private file did not match the normalized migration specification")
	}
	mu.Lock()
	defer mu.Unlock()
	if validations != 2 {
		t.Fatalf("validated %d declarations, want two identical valid preparations", validations)
	}
}

func TestCopyPreparedDeployUsesSavedFileAndCorrectBase(t *testing.T) {
	root := t.TempDir()
	session := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	for _, tc := range []struct {
		name, path, file string
		ctx              context.Context
		migration, job   bool
		base             int64
		flags            string
	}{
		{"attached", filepath.Join(root, "my-copy.json"), "my-copy.json", session, false, false, 0, "--if-empty --wait"},
		{"relative", "out/копия.json", "out/копия.json", t.Context(), false, false, 8, "--if-revision 8 --wait"},
		{"migration", filepath.Join(root, "migration.json"), "migration.json", session, true, false, 3, "--if-revision 3"},
		{"job", "first.json", "first.json", session, false, true, 0, "--if-empty"},
		{"outside session", "/other/copied.json", "PATH", session, false, false, 0, "--if-empty --wait"},
		{"control byte", "draft\nnext", "PATH", t.Context(), false, false, 0, "--if-empty --wait"},
		{"not one argument", "user file.json", "PATH", t.Context(), false, false, 0, "--if-empty --wait"},
		{"expansion", "$HOME/file.json", "PATH", t.Context(), false, false, 0, "--if-empty --wait"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := command{outFile: tc.path, output: "table"}
			report := copyReport{Phase: "prepared", Destination: cliintent.Target{EnvironmentID: reservationEnv}, DestinationBaseRevision: tc.base,
				DatabaseMigration: tc.migration, saveJobBeforeAssignment: tc.job}
			var out bytes.Buffer
			if err := writeCopyReport(tc.ctx, &out, cmd, report); err != nil {
				t.Fatal(err)
			}
			want := "  deploy --env env/" + reservationEnv + " --spec " + tc.file + " " + tc.flags + "\n"
			if !strings.Contains(out.String(), want) || strings.Contains(out.String(), root) ||
				(tc.file == "PATH" && strings.Contains(out.String(), tc.path)) {
				t.Fatalf("unexpected continuation %q", out.String())
			}
			for _, format := range []string{"json", "name"} {
				cmd.output = format
				out.Reset()
				if err := writeCopyReport(tc.ctx, &out, cmd, report); err != nil || strings.Contains(out.String(), tc.path) || strings.Contains(out.String(), "deploy --env") {
					t.Fatal("command or local filename reached machine output")
				}
			}
		})
	}
}
