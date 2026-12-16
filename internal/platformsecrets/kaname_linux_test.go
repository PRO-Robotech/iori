// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformsecrets

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestKanameAgentEnvironment(t *testing.T) {
	dir := t.TempDir()
	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	j, m := filepath.Join(dir, "jwks-encryption.key"), filepath.Join(dir, "second-factor-encryption.key")
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	refuse := func(other ...string) {
		t.Helper()
		if env, err := kanameEnvironment(dir, other); err == nil || env != nil || strings.Contains(err.Error(), a) || strings.Contains(err.Error(), b) {
			t.Fatal("invalid input accepted or secret returned in a diagnostic")
		}
	}
	write(j, a)
	refuse()
	write(m, b)
	env, err := kanameEnvironment(dir, []string{"TZ=UTC"})
	if err != nil || !slices.Equal(env, []string{"TZ=UTC", jwksEnv + a, secondFactorEnv + b}) {
		t.Fatal("incomplete Kaname environment")
	}
	refuse(jwksEnv + a)
	refuse(secondFactorEnv)
	for _, bad := range []string{a, b + "\n", strings.ToUpper(b), b[:63], strings.Repeat("q", 64)} {
		write(m, bad)
		refuse()
	}
	write(m, b)
	if err := os.Chmod(m, 0640); err != nil {
		t.Fatal(err)
	}
	refuse()
	if err := os.Rename(m, m+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(m+".old", m); err != nil {
		t.Fatal(err)
	}
	refuse()
}
