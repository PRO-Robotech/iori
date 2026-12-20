//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const fixtureNotesSource = "registry.test:5443/iori/imports/notes@" + fixtureImportDigest

func TestImageImportNotesExampleRequiresInstalledCanonicalSource(t *testing.T) {
	for _, arguments := range []string{
		"--example Notes",
		"--example other",
		"--example notes --example notes",
		"--example notes --source " + fixtureNotesSource,
		"--source " + fixtureNotesSource + " --example notes",
		"--example=",
	} {
		_, err := parseCommand(strings.Fields("image import " + arguments))
		if err == nil {
			t.Errorf("accepted invalid image arguments %q", arguments)
		}
	}
	args := strings.Fields("image import --example notes --app app/" + reservationApp)
	t.Setenv("IORI_ADMIN_NOTES_IMAGE", fixtureNotesSource)
	for _, ctx := range []context.Context{
		t.Context(),
		context.WithValue(t.Context(), adminNotesImageKey{}, ""),
		context.WithValue(t.Context(), adminNotesImageKey{}, fixtureImportSource),
		context.WithValue(t.Context(), adminNotesImageKey{}, strings.Replace(fixtureNotesSource, "notes@", "notes-copy@", 1)),
		context.WithValue(t.Context(), adminNotesImageKey{}, strings.Replace(fixtureNotesSource, ":5443", "", 1)),
		context.WithValue(t.Context(), adminNotesImageKey{}, strings.Replace(fixtureNotesSource, "@"+fixtureImportDigest, ":latest", 1)),
		context.WithValue(t.Context(), adminNotesImageKey{}, fixtureNotesSource+"?unexpected"),
	} {
		var out, diag bytes.Buffer
		if code := run(ctx, args, &out, &diag); code != 2 || out.Len() != 0 ||
			strings.TrimSpace(diag.String()) != errImageImportNotes.Error() {
			t.Fatalf("an unconfigured or noncanonical example reached publication, exit %d", code)
		}
	}
}

func TestImageImportNotesExampleThroughAttachedAdmin(t *testing.T) {
	t.Setenv("IORI_ADMIN_NOTES_IMAGE", fixtureNotesSource)
	t.Setenv("IORI_ADMIN_NOTES_SECRET", "private-unrelated-value")
	env := adminTunnelEnvironment(t.TempDir())
	if !slices.Contains(env, "IORI_ADMIN_NOTES_IMAGE="+fixtureNotesSource) ||
		strings.Contains(strings.Join(env, "\n"), "private-unrelated-value") {
		t.Fatal("console worker environment did not project just the installed example pin")
	}
	f := newFirstApplyFixture(t)
	configured, signIn := configureFirstDeploymentAdmin(t, f, func(w http.ResponseWriter, r *http.Request) bool {
		switch r.Method + " " + r.URL.Path {
		case "GET " + appOnboardingTestPath:
			fmt.Fprintf(w, `{"id":%q,"accountId":%q,"projectId":%q,"name":"api","registration":"confirmed","createdAt":%q}`,
				reservationApp, adminProjectAccount, adminProjectFixtureID, firstApplyTestTime)
		case "GET /iori/v1/applications":
			if r.URL.Query().Get("projectId") != adminProjectFixtureID || r.URL.Query().Get("filter") != `name="api"` {
				t.Error("named notes import escaped the selected project or exact name")
			}
			fmt.Fprintf(w, `{"applications":[{"id":%q,"accountId":%q,"projectId":%q,"name":"api","registration":"confirmed","createdAt":%q}]}`,
				reservationApp, adminProjectAccount, adminProjectFixtureID, firstApplyTestTime)
		case "POST " + fixtureImportURL:
			body, _ := io.ReadAll(r.Body)
			if string(body) != `{"source":"`+fixtureNotesSource+`"}` || r.Header.Get("Authorization") != "Bearer "+f.primary {
				t.Error("the example and explicit import must each send the same pinned source to the exact App with the primary credential")
			}
			f.count["notes image"]++
			fmt.Fprintf(w, `{"state":"published","image":%q}`, fixtureImportImage)
		default:
			return false
		}
		return true
	})
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	var out, diag bytes.Buffer
	script := firstApplyScript{steps: []func() string{func() string {
		signIn()
		return "context use --project project/" + adminProjectFixtureID + "\n" +
			"context use --app app/" + reservationApp + "\n" +
			"image import --example notes\n" +
			"image import --app app/api --example notes\n" +
			"image import --app app/" + reservationApp + " --source " + fixtureNotesSource + "\nexit\n"
	}}}
	code := adminSession(ctx, root, configured, &script, &out, &diag)
	f.mu.Lock()
	calls := f.count["notes image"]
	f.mu.Unlock()
	if code != 0 || calls != 3 || strings.Count(out.String(), fixtureImportImage) != 3 {
		t.Fatalf("attached notes imports did not verify the same publication, exit %d and %d posts", code, calls)
	}
}
