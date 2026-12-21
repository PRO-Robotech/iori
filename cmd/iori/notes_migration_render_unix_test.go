//go:build unix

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
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	notesMigrationTestEnv  = "ien-0123456789abcdefh"
	notesMigrationTestPath = "/iori/v1/environments/" + notesMigrationTestEnv
)

func TestNotesMigrationRenderArguments(t *testing.T) {
	const base = "spec render notes env/migration --stage migration"
	for _, command := range []string{
		base,
		base + " --database-env staging",
		base + " --database-env env/ien-invalid",
		base + " --database-env env/migration",
		base + " --database-env env/staging --database-env env/production",
		base + " --database-env env/staging --config config/" + notesFixtureConfig,
		base + " --database-env env/staging --secret-version 5",
		"spec render notes env/migration --stage order --database-env env/staging",
		"spec render notes env/migration --stage application --database-env env/staging",
	} {
		if _, err := parseCommand(strings.Fields(command)); err == nil {
			t.Errorf("unexpectedly accepted %q", command)
		}
	}
	cmd, err := parseCommand(strings.Fields(base + " --database-env env/" + reservationEnv + " --out-file migration.yaml"))
	if err != nil || cmd.envID != "migration" || cmd.notesSpec.databaseEnv != reservationEnv || cmd.output != "yaml" || cmd.outFile != "migration.yaml" {
		t.Fatalf("could not select separate Notes migration environments: %+v, %v", cmd.notesSpec, err)
	}
	cmd, err = parseCommand(strings.Fields(base + " --database-env env/staging -o json --profile example"))
	if err != nil || cmd.output != "json" || cmd.profile != "example" {
		t.Fatalf("could not select JSON output and an explicit profile: %v", err)
	}
}

func TestNotesMigrationRenderThroughAttachedAdmin(t *testing.T) {
	t.Setenv("IORI_ADMIN_NOTES_IMAGE", fixtureNotesSource)
	testNotesMigrationRenderThroughAttachedAdmin(t, fixtureImportImage, "", alternateNotesImage())
}

func TestNotesMigrationRenderImportedImageThroughAttachedAdmin(t *testing.T) {
	t.Setenv("IORI_ADMIN_NOTES_IMAGE", "")
	image := alternateNotesImage()
	testNotesMigrationRenderThroughAttachedAdmin(t, image, " --image "+image, fixtureImportImage)
}

func testNotesMigrationRenderThroughAttachedAdmin(t *testing.T, image, imageFlag, substitutedImage string) {
	t.Helper()
	f := newNotesRenderFixture(t, image)
	fixture := notesMigrationRenderFixture{notes: f, substitutedImage: substitutedImage, declaration: &ioriv1.ApplicationSpec{
		SchemaVersion: "1",
		Components: []*ioriv1.ComponentSpec{{
			ComponentId: "migrate", Kind: "job", Image: image, RunKey: proto.String("notes-schema-001"),
			Args: &ioriv1.StringValues{Values: []string{"migrate"}},
			DatabaseMigration: &ioriv1.JobDatabaseMigration{
				EnvironmentId: reservationEnv, RequestId: "notes-db", RegisteredVersion: f.dbVersion,
			},
		}},
	}}
	f.serveExtraIori = fixture.serveIori
	configured, signIn := f.configureNotes()
	configured.Registration.GrantAccounts = ioriclient.ProjectGrantAccounts{ReaderID: adminProjectReader, ControllerID: adminProjectControl}
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	var out, diag bytes.Buffer
	reset := func() {
		out.Reset()
		diag.Reset()
	}
	render := "spec render notes env/migration --stage migration --database-env env/staging" + imageFlag
	fileRender := render + " --out-file migration.yaml\n"
	sameEnv := "spec render notes env/" + notesMigrationTestEnv + " --stage migration --database-env env/migration --out-file migration.yaml" + imageFlag + "\n"
	const choose = "context use --project project/" + adminProjectFixtureID + "\ncontext use --app app/" + reservationApp + "\n"
	script := firstApplyScript{steps: []func() string{func() string { signIn(); return choose }}}
	rejectedCases := []struct{ mode, command, diagnostic string }{
		{"", sameEnv, "different environments"},
		{"assigned", fileRender, "checking that the Job environment is unassigned"},
		{"foreign order", fileRender, "resource outside the requested name or scope"},
		{"different order image", fileRender, "checking the saved Notes order"},
		{"pending", fileRender, "PostgreSQL reports Pending"},
		{"different validation image", fileRender, "validation did not confirm the requested Notes declaration"},
		{"changed order", fileRender, "PostgreSQL order changed during rendering"},
		{"foreign Job", fileRender, "rechecking the migration Job environment"},
		{"lost readiness", fileRender, "rechecking PostgreSQL readiness"},
	}
	if imageFlag != "" {
		rejectedCases = append(rejectedCases, struct{ mode, command, diagnostic string }{
			"", strings.Replace(fileRender, image, substitutedImage, 1), "Use the same --image as the saved order.",
		})
	}
	for _, rejected := range rejectedCases {
		script.steps = append(script.steps, func() string {
			reset()
			f.mu.Lock()
			fixture.mode, fixture.validated = rejected.mode, false
			f.mu.Unlock()
			return rejected.command
		}, func() string {
			if out.Len() != 0 || !strings.Contains(diag.String(), rejected.diagnostic) || strings.Contains(diag.String(), "\napply env/") {
				t.Fatalf("case %q did not fail closed: %q / %q", rejected.mode, &out, &diag)
			}
			if _, err := os.Stat("migration.yaml"); !os.IsNotExist(err) {
				t.Fatalf("case %q wrote an unverified migration file: %v", rejected.mode, err)
			}
			return "\n"
		})
	}
	script.steps = append(script.steps, func() string {
		reset()
		f.mu.Lock()
		fixture.mode, fixture.validated = "", false
		f.mu.Unlock()
		return fileRender + fileRender
	}, func() string {
		if out.Len() != 0 || strings.Count(diag.String(), "\napply env/"+notesMigrationTestEnv+" -f migration.yaml --if-empty\n") != 2 ||
			!strings.Contains(diag.String(), "\nenv assign --env env/"+notesMigrationTestEnv+" --controller "+adminProjectControl+" --expected-generation 0 --expected-spec-revision 1\n") ||
			!strings.Contains(diag.String(), "\nget assignment --env env/"+notesMigrationTestEnv+"\n") ||
			!strings.Contains(diag.String(), "\ndatabase migration preview --env env/"+notesMigrationTestEnv+"\n") ||
			!strings.Contains(diag.String(), "\ndatabase migration approve --env env/"+notesMigrationTestEnv+" --target-digest sha256:DIGEST\n") ||
			!strings.Contains(diag.String(), "database/"+f.source+" in env/"+reservationEnv) || strings.Contains(diag.String(), "--wait") {
			t.Fatalf("migration guidance lost an exact target or usable command: %q / %q", &out, &diag)
		}
		declaration, err := readSpec("migration.yaml")
		if err != nil || !proto.Equal(declaration, fixture.declaration) {
			t.Fatalf("expected the one migration Job with no application bindings: %v", err)
		}
		info, err := os.Stat("migration.yaml")
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("expected a private migration file: %v", err)
		}
		writeFixture(t, "occupied.yaml", []byte("previous file contents"))
		reset()
		return render + " --out-file occupied.yaml\n"
	}, func() string {
		raw, err := os.ReadFile("occupied.yaml")
		if err != nil || string(raw) != "previous file contents" || out.Len() != 0 ||
			!strings.Contains(diag.String(), "--out-file already exists") || strings.Contains(diag.String(), "\napply env/") {
			t.Fatalf("migration rendering did not preserve the existing file: %v, %q / %q", err, &out, &diag)
		}
		reset()
		return render + " -o json\n"
	}, func() string {
		var declaration ioriv1.ApplicationSpec
		if err := protojson.Unmarshal(out.Bytes(), &declaration); err != nil || !proto.Equal(&declaration, fixture.declaration) {
			t.Fatalf("JSON output differed from the verified Job: %v", err)
		}
		for _, private := range []string{f.primary, f.registration, f.vault} {
			if strings.Contains(out.String(), private) || strings.Contains(diag.String(), private) {
				t.Fatal("migration output exposed credential material")
			}
		}
		return "exit\n"
	})
	if code := adminSession(ctx, root, configured, &script, &out, &diag); code != 0 || fixture.validationCount != 8 {
		t.Fatalf("migration journey ended with exit %d and %d validations", code, fixture.validationCount)
	}
}

type notesMigrationRenderFixture struct {
	notes            *notesRenderFixture
	declaration      *ioriv1.ApplicationSpec
	substitutedImage string
	mode             string
	validated        bool
	validationCount  int
}

// Only the expected read routes and read-only validation are handled here.
// The common fixture rejects any other write that rendering might attempt.
func (f *notesMigrationRenderFixture) serveIori(w http.ResponseWriter, r *http.Request) bool {
	notes := f.notes
	environment := func(id, name string) *ioriv1.Environment {
		return &ioriv1.Environment{Id: id, Name: name, ApplicationId: reservationApp,
			AccountId: adminProjectAccount, ProjectId: adminProjectFixtureID, Registration: "confirmed", CreatedAt: timestamppb.New(notes.created)}
	}
	send := func(message proto.Message) {
		_, _ = w.Write(projectGrantRecoveryJSON(notes.t, message))
	}
	if r.Header.Get(wirejson.VaultAuthorizationHeader) != "" {
		notes.t.Error("migration used a Vault credential")
		w.WriteHeader(http.StatusUnauthorized)
		return true
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /iori/v1/environments":
		var env *ioriv1.Environment
		switch r.URL.Query().Get("filter") {
		case `name="migration"`:
			env = environment(notesMigrationTestEnv, "migration")
		case `name="staging"`:
			env = environment(reservationEnv, "staging")
		}
		if r.URL.Query().Get("applicationId") != reservationApp || env == nil {
			notes.t.Error("migration did not resolve an exact name in the selected App")
			w.WriteHeader(http.StatusBadRequest)
			break
		}
		send(&ioriv1.ListEnvironmentsResponse{Environments: []*ioriv1.Environment{env}})
	case "GET " + notesMigrationTestPath:
		env := environment(notesMigrationTestEnv, "migration")
		if f.validated && f.mode == "foreign Job" {
			env.ApplicationId = "iap-0123456789abcdefh"
		}
		send(&ioriv1.EnvironmentView{Environment: env, SpecState: proto.String("absent"), WritePrecondition: proto.String(firstApplyTestCAS)})
	case "GET " + notesMigrationTestPath + "/controllerAssignment", "GET " + firstApplyTestPath + "/controllerAssignment":
		env := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/iori/v1/environments/"), "/controllerAssignment")
		view := &ioriv1.AssignmentView{Address: &ioriv1.EnvironmentAddress{
			AccountId: adminProjectAccount, ProjectId: adminProjectFixtureID, ApplicationId: reservationApp, EnvironmentId: env,
		}, State: "not_requested", LastGeneration: proto.Int64(0)}
		if f.mode == "assigned" {
			at := timestamppb.New(notes.created.Truncate(time.Millisecond))
			view.State, view.LastGeneration = "active", proto.Int64(1)
			view.Active = &ioriv1.AssignmentEntry{Generation: 1, ControllerSubjectId: adminProjectControl, RequestedAt: at, ActivatedAt: at}
			view.PlanState, view.ProtectedTargetsDigest = proto.String("usable"), proto.String(firstApplyTestDigest)
		}
		send(view)
	case "GET " + firstApplyTestPath:
		env := environment(reservationEnv, "staging")
		order := notes.order
		if f.mode == "foreign order" {
			env.ApplicationId = "iap-0123456789abcdefh"
		}
		if f.mode == "different order image" {
			var err error
			order, err = spec.NormalizeV1(notesOrderSpec(f.substitutedImage), spec.Version4)
			if err != nil {
				notes.t.Error(err)
			}
		}
		revision := int64(1)
		if f.validated && f.mode == "changed order" {
			revision++
		}
		send(&ioriv1.EnvironmentView{Environment: env, SpecState: proto.String("present"), WritePrecondition: proto.String(firstApplyTestCAS),
			Current: &ioriv1.SpecSnapshot{Revision: revision, SpecDigest: order.Digest, NormalizationVersion: spec.Version4,
				Spec: order.Spec, CreatedAt: timestamppb.New(notes.created)},
			DatabaseOrderTargets: []*ioriv1.DatabaseOrderTarget{{RequestId: "notes-db", SourceId: notes.source}},
		})
	case "GET " + firstApplyTestPath + "/databaseRequests/notes-db/status":
		reason := dborderstatus.PostgreSQLReady
		if f.mode == "pending" || (f.validated && f.mode == "lost readiness") {
			reason = dborderstatus.WaitingForPostgreSQL
		}
		phase, next := dborderstatus.Condition(reason)
		now := time.Now().UTC()
		until := now.Add(10 * time.Second)
		_ = json.NewEncoder(w).Encode(dborderstatus.Status{EnvironmentID: reservationEnv, RequestID: "notes-db", SourceID: notes.source,
			Class: spec.DatabaseClassPostgresSmall, Revision: 1, Phase: phase, Reason: reason, NextAction: next,
			EvaluatedAt: now, ObservedAt: &now, FreshUntil: &until})
	case "POST " + notesMigrationTestPath + ":validateSpec":
		f.validated = true
		f.validationCount++
		body, _ := io.ReadAll(r.Body)
		var input ioriv1.ApplicationSpec
		if protojson.Unmarshal(body, &input) != nil || !proto.Equal(&input, f.declaration) || r.Header.Get("Idempotency-Key") != "" {
			notes.t.Error("migration validation did not submit the exact read-only Job")
			w.WriteHeader(http.StatusBadRequest)
			break
		}
		if f.mode == "different validation image" {
			input.Components[0].Image = f.substitutedImage
		}
		normalized, err := spec.NormalizeV1(&input, spec.WriteVersion(&input))
		if err != nil {
			notes.t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			break
		}
		send(&ioriv1.ValidateSpecReply{Valid: proto.Bool(true), NormalizationVersion: spec.Version3, Spec: normalized.Spec})
	default:
		if r.Method != http.MethodGet {
			notes.t.Errorf("migration rendering attempted an unexpected write: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return true
		}
		return false
	}
	return true
}

func alternateNotesImage() string {
	return strings.Replace(fixtureImportImage, fixtureImportDigest, fmt.Sprintf("sha256:%064x", 1), 1)
}
