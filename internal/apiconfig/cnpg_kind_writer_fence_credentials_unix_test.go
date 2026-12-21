//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestCNPGKindWriterFenceCredentials(t *testing.T) {
	const token = "fixture.bearer-token_1"
	for _, tt := range []struct {
		name string
		raw  string
		mode os.FileMode
		want string
	}{
		{name: "projected token", raw: token, mode: 0400, want: token},
		{name: "one trailing newline", raw: token + "\n", mode: 0400, want: token},
		{name: "leading space", raw: " " + token, mode: 0400},
		{name: "extra trailing newline", raw: token + "\n\n", mode: 0400},
		{name: "empty", mode: 0400},
		{name: "oversized", raw: strings.Repeat("a", (16<<10)+1), mode: 0400},
		{name: "group writable", raw: token, mode: 0660},
		{name: "world readable", raw: token, mode: 0644},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mount := protectedFixtureDir(t)
			generation := filepath.Join(mount, testGeneration)
			if err := os.Mkdir(generation, 0755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, generation, "token", []byte(tt.raw), tt.mode)
			path := filepath.Join(mount, "token")
			link(t, testGeneration, filepath.Join(mount, "..data"))
			link(t, "..data/token", path)

			controller := cnpgFenceController{tokenFile: path}
			got, err := controller.credentials(t.Context())
			if tt.want == "" {
				if got != "" || !errors.Is(err, dborderowner.ErrUnavailable) {
					t.Fatalf("credentials did not reject the token: %v", err)
				}
			} else if got != tt.want || err != nil {
				t.Fatalf("credentials did not accept the projected token: %v", err)
			}
		})
	}
}

func TestReadEffectTokenMaterialProjectionFallback(t *testing.T) {
	const token = "fixture.bearer-token_1"
	dir := protectedFixtureDir(t)
	private := writeFile(t, dir, "private", []byte(token), 0400)
	projected := filepath.Join(dir, "projected")
	for _, tt := range []struct {
		name       string
		path       string
		readError  error
		want       string
		projection bool
	}{
		{name: "ordinary private file", path: private, want: token},
		{name: "allowed projection", path: projected, want: token, projection: true},
		{name: "rejected projection", path: projected, readError: trustedfile.ErrUnsafe, projection: true},
		{name: "relative path", path: "projected", readError: trustedfile.ErrUnsafe},
	} {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			got, err := readEffectTokenMaterial(tt.path, func(path string, limit int) ([]byte, error) {
				called = true
				if path != tt.path || limit != 16<<10 {
					t.Fatalf("unexpected projection read %q with limit %d", path, limit)
				}
				if tt.readError != nil {
					return nil, tt.readError
				}
				return []byte(token), nil
			})
			if called != tt.projection || string(got) != tt.want || !errors.Is(err, tt.readError) {
				t.Fatalf("unexpected token material result: projection read=%t, err=%v", called, err)
			}
		})
	}
	if raw, err := readEffectTokenMaterial(projected, nil); len(raw) != 0 || err == nil {
		t.Fatal("accepted projection without an enabled projection reader")
	}
}
