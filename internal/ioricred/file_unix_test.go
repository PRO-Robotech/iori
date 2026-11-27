//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioricred

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestFileProviderProtectsAndReloadsToken(t *testing.T) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier := verifierFixture(t, public, tokenpolicy.AlgEdDSA)
	path := filepath.Join(protectedFixtureDir(t), "selected-token")
	provider := verifier.FileProvider(path)
	now := time.Now().Truncate(time.Second)
	first := jwtFixture(t, key, accessHeader(tokenpolicy.AlgEdDSA), serviceClaims(now))
	if err := os.WriteFile(path, []byte(first+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if credential, err := provider(t.Context()); err != nil || credential.Bearer != first {
		t.Fatalf("protected token was not read: %v", err)
	}
	secondClaims := serviceClaims(now)
	secondClaims["jti"] = "tok_other"
	second := jwtFixture(t, key, accessHeader(tokenpolicy.AlgEdDSA), secondClaims)
	replacement := path + "-replacement"
	if err := os.WriteFile(replacement, []byte(second), 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if credential, err := provider(t.Context()); err != nil || credential.Bearer != second {
		t.Fatalf("rotated token was not read: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if credential, err := provider(t.Context()); !errors.Is(err, ErrTokenFile) || credential.Bearer != "" {
		t.Fatal("provider accepted a token readable by other users")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	alias := path + "-alias"
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.FileProvider(alias)(t.Context()); !errors.Is(err, ErrTokenFile) {
		t.Fatal("provider followed a final symlink")
	}
	parentLink := filepath.Join(protectedFixtureDir(t), "parent-link")
	if err := os.Symlink(filepath.Dir(path), parentLink); err != nil {
		t.Fatal(err)
	}
	throughLink := filepath.Join(parentLink, filepath.Base(path))
	if _, err := verifier.FileProvider(throughLink)(t.Context()); !errors.Is(err, ErrTokenFile) {
		t.Fatal("provider followed an intermediate symlink")
	}
	if _, err := trustedfile.Read(throughLink, 16<<10, false); !errors.Is(err, trustedfile.ErrUnsafe) {
		t.Fatal("public key loader followed an intermediate symlink")
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 17<<10)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := provider(t.Context()); !errors.Is(err, ErrTokenFile) {
		t.Fatal("provider accepted an oversized file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if credential, err := provider(t.Context()); !errors.Is(err, ErrTokenFile) || credential.Bearer != "" {
		t.Fatal("provider returned an earlier credential after file removal")
	}
}
