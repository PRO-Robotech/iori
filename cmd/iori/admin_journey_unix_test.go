//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
)

func TestAttachedReservationResumesPrintedDefaultPath(t *testing.T) {
	for _, kind := range []string{"app", "env"} {
		t.Run(kind, func(t *testing.T) {
			dir := protectedFixtureDir(t)
			t.Chdir(dir)
			ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, dir)
			id := ids.NewID("ior")
			var posts, reads atomic.Int32
			configureVaultWriteCLI(t, dir, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == "POST" && r.URL.Path == map[string]string{"app": "/iori/v1/applications", "env": "/iori/v1/environments"}[kind]:
					posts.Add(1)
				case r.Method == "GET" && r.URL.RequestURI() == "/operations/"+id:
					reads.Add(1)
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				fmt.Fprint(w, reservationOperation(kind, id, reservationProject, reservationApp, "fixture-user"))
			})
			profiles := filepath.Join(dir, "iori", "profiles")
			if err := os.Rename(filepath.Join(profiles, "fixture.json"), filepath.Join(profiles, "default.json")); err != nil {
				t.Fatal(err)
			}
			t.Setenv("IORI_PROFILE", "default")
			args := []string{"app", "create", "--project", reservationProject, "--reserve-only"}
			if kind == "env" {
				args = []string{"env", "create", "--app", reservationApp, "--reserve-only"}
			}
			var out, diag bytes.Buffer
			if code := runAttachedAdminCommand(ctx, args, &out, &diag); code != 0 || !strings.Contains(out.String(), id) {
				t.Fatalf("reserve exit %d, %s", code, diag.String())
			}
			line, _, _ := strings.Cut(diag.String(), "\n")
			path, ok := strings.CutPrefix(line, "Iori intent file ")
			if !ok || filepath.Dir(path) != dir || !validAdminTunnelFile(dir, path) || !strings.HasSuffix(path, ".intent.json") {
				t.Fatalf("unusable reservation file %q", line)
			}
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
				t.Fatal("reservation journal permissions")
			}
			for _, ref := range []string{path, filepath.Base(path)} {
				out.Reset()
				diag.Reset()
				code := runAttachedAdminCommand(ctx, []string{"resume", "--intent-file", ref}, &out, &diag)
				if code != 0 || !strings.Contains(out.String(), id) {
					t.Fatalf("resume exit %d, %s", code, diag.String())
				}
			}
			if posts.Load() != 1 || reads.Load() != 2 {
				t.Fatalf("%d submissions, %d receipt reads", posts.Load(), reads.Load())
			}
		})
	}
}

func TestAttachedIntentPathsRespectSessionBoundaries(t *testing.T) {
	root := protectedFixtureDir(t)
	for _, name := range []string{"app create", "env create", "env assign", "deploy", "rollback", "promote", "start", "stop", "secret create", "config create", "secret update", "config update", "secret delete", "config delete"} {
		a, b := command{name: name}, command{name: name}
		setAttachedIntent(root, &a)
		setAttachedIntent(root, &b)
		if a.intentFile == b.intentFile || !validAdminTunnelFile(root, a.intentFile) || filepath.Dir(a.intentFile) != root {
			t.Fatalf("invalid generated journal for %s", name)
		}
		for _, path := range []string{"chosen.json", "../different/work.json", filepath.Join(root, "iori", "intents", "nested.json")} {
			c := command{name: name, intentFile: path}
			setAttachedIntent(root, &c)
			if c.intentFile != path || validAdminTunnelFile(root, c.intentFile) != (path == "chosen.json") {
				t.Fatalf("unsafe explicit journal: %s", name)
			}
		}
	}
	for _, name := range []string{"resume", "project create", "project status", "auth status", "env describe", "config read"} {
		c := command{name: name}
		setAttachedIntent(root, &c)
		if c.intentFile != "" {
			t.Errorf("%s received an unrelated auto-generated path", name)
		}
	}
	p := attachedProjectIntent(root, "/other/user1.json")
	if p != attachedProjectIntent(root, "/other/user1.json") || p == attachedProjectIntent(root, "/other/user2.json") ||
		!validAdminTunnelFile(root, p) || validAdminTunnelFile(filepath.Join(root, "other"), p) || strings.Contains(p, "user1") {
		t.Fatal("default project journal selector is not stable or escapes the current session")
	}
}

func TestAdminConsoleHelpAliasesAndProjectRecovery(t *testing.T) {
	for _, key := range []string{"IORI_TOKEN_FILE", vaultTokenFileEnv, vaultAudienceEnv, vaultClientIDEnv} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	root := protectedFixtureDir(t)
	ctx := context.WithValue(t.Context(), adminTunnelWorkspaceKey{}, root)
	for _, tc := range []struct{ input, want string }{
		{"iori --help", "get "}, {"-h", "auth login"}, {"iori help project create", "get accounts"},
		{"project create --help", "project status --operation"}, {"help project status", "single read"},
		{"iori project status --help", "single read"}, {"help app create", "--reservation"},
		{"env create --help", "--reserve-only"}, {"help resume", "original intent"},
		{"delete --help", "--if-revision 0"},
		{"project grant --help", "To give a colleague project visibility, use grant create --help."},
		{"help project grant", "registration service account and controller"},
		{"grant create --help", "For the controller and registration service account, use project grant --help."},
	} {
		var out, diag bytes.Buffer
		got := adminSession(ctx, root, profile{}, strings.NewReader(tc.input+"\nexit\n"), &out, &diag)
		if got != 0 || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "kubelet-credential-provider") {
			t.Errorf("console %q returned %d without %q: %s", tc.input, got, tc.want, diag.String())
		}
	}
	for _, cmd := range []string{"--help", "console --help", "register -h", "--port 17240 console -h", "--help console"} {
		var out bytes.Buffer
		if got := runAdmin(ctx, append([]string{"attach"}, strings.Fields(cmd)...), nil, &out, io.Discard); got != 0 || out.String() != adminAttachUsage+"\n" {
			t.Errorf("unexpected attach help for %q", cmd)
		}
		for _, want := range []string{"site operator", "loopback-only Kubernetes port-forward", "17240 carries the admin connection", "48123 carries the browser sign-in callback"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("attach help for %q did not include %q", cmd, want)
			}
		}
	}
}

func TestAdminInteractiveHandshakeIsExactAndPresentationOnly(t *testing.T) {
	for _, tc := range []struct {
		line      string
		ok, human bool
	}{
		{"console\n", true, false}, {"console --interactive\n", true, true}, {"console --terminal-v1\n", true, true},
		{"console --terminal-v2\n", false, false}, {"console --interactive --profile alt\n", false, false},
		{"console  --interactive\n", false, false}, {"register --test-mailbox --interactive\n", false, false},
		{"register --test-mailbox\n", true, false}, {"console --interactive\r\n", false, false},
	} {
		command, _, ok := readAdminTunnelCommand(bufio.NewReader(strings.NewReader(tc.line)))
		if ok != tc.ok || command.interactive != tc.human || ok && command.line() != tc.line {
			t.Errorf("incorrect handshake %q", tc.line)
		}
	}
}
