// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKyvernoDockerHelperReadsRotatingProjection(t *testing.T) {
	root := t.TempDir()
	for name, token := range map[string]string{"epoch-1": "aGVhZGVy.cGF5bG9hZDE.c2ln", "epoch-2": "aGVhZGVy.cGF5bG9hZDI.c2ln"} {
		directory := filepath.Join(root, name)
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "token"), []byte(token), 0400); err != nil {
			t.Fatal(err)
		}
	}
	tokenFile := filepath.Join(root, "token")
	if err := os.Symlink("..data/token", tokenFile); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"epoch-1", "epoch-2"} {
		stage := filepath.Join(root, "..data_tmp")
		if err := os.Symlink(name, stage); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(stage, filepath.Join(root, "..data")); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if runKyvernoDockerHelper([]string{"get"}, strings.NewReader(kyvernoRegistry+"\n"), &output, tokenFile) != 0 {
			t.Fatal("helper rejected a valid projection")
		}
		var auth map[string]string
		currentToken, err := os.ReadFile(filepath.Join(root, name, "token"))
		if err != nil || json.Unmarshal(output.Bytes(), &auth) != nil || len(auth) != 2 ||
			auth["Username"] != "zot" || auth["Secret"] != string(currentToken) {
			t.Fatal("helper did not return the current projected token")
		}
	}
}

func TestKyvernoDockerHelperRejectsForeignAndMalformedInputs(t *testing.T) {
	for _, tc := range []struct {
		name, server, token string
		args                []string
	}{
		{"other registry", "elsewhere.example.test", "aGVhZGVy.cGF5bG9hZA.c2ln", []string{"get"}},
		{"wrong port", "zot.prt-zot.svc.cluster.local:4000", "aGVhZGVy.cGF5bG9hZA.c2ln", []string{"get"}},
		{"expanded repository", kyvernoRegistry + "/repo", "aGVhZGVy.cGF5bG9hZA.c2ln", []string{"get"}},
		{"missing projection", kyvernoRegistry, "", []string{"get"}},
		{"malformed token", kyvernoRegistry, "fixture-do-not-print", []string{"get"}},
		{"oversized token", kyvernoRegistry, strings.Repeat("a", kyvernoVerifierTokenLimit+1), []string{"get"}},
		{"unsupported store operation", kyvernoRegistry, "aGVhZGVy.cGF5bG9hZA.c2ln", []string{"store"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tokenFile := filepath.Join(t.TempDir(), "token")
			if tc.token != "" {
				if err := os.WriteFile(tokenFile, []byte(tc.token), 0400); err != nil {
					t.Fatal(err)
				}
			}
			var output bytes.Buffer
			if runKyvernoDockerHelper(tc.args, strings.NewReader(tc.server), &output, tokenFile) == 0 ||
				output.Len() == 0 || strings.Contains(output.String(), `"Secret"`) ||
				(tc.token != "" && strings.Contains(output.String(), tc.token)) {
				t.Fatal("helper failed to reject input safely")
			}
		})
	}
}

func TestInstallKyvernoRegistryHelperCanRepeat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iori")
	payload := []byte("a fixture copied in place of the Iori executable")
	if err := os.WriteFile(path, payload, 0500); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for range 2 {
		if err := installKyvernoRegistryHelper(path, dir); err != nil {
			t.Fatal(err)
		}
	}
	destination := filepath.Join(dir, kyvernoDockerHelper)
	result, err := os.ReadFile(destination)
	if err != nil || !bytes.Equal(result, payload) {
		t.Fatal("helper is absent or differs from its executable source")
	}
	info, err := os.Stat(destination)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0555 {
		t.Fatal("helper is not a read-only executable")
	}
}
