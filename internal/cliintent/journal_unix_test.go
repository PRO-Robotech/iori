//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	testOrigin    = "https://iori.example"
	testRequestID = "fd88fefa-73bd-4759-a97f-e64a3b42a76c"
	testOperation = "ior0123456789abcdefg"
)

var testBody = []byte(`{"spec":{"example":"contents must not be saved verbatim"}}`)

func newTestIntent(t *testing.T) Intent {
	t.Helper()
	target := &ioriv1.EnvironmentAddress{
		AccountId: "acc_account", ProjectId: "prj_project", ApplicationId: "iap-0123456789abcdefg", EnvironmentId: "ien-0123456789abcdefg",
	}
	intent, err := New(Deploy, "https://IORI.example:443/", Actor{SubjectID: "user:usr_subject", ClientID: "uoc_client"},
		target, "0123456789abcdef", testBody, Source{SpecPath: filepath.Join(t.TempDir(), "spec.json")})
	if err != nil {
		t.Fatal(err)
	}
	return intent
}

func createTestJournal(t *testing.T, path string, intent Intent) *Journal {
	t.Helper()
	j, err := Create(context.Background(), path, intent)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	return j
}

func TestJournalCreateExclusiveAndPrivate(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", filepath.Join(protectedFixtureDir(t), "state"))
	intent := newTestIntent(t)
	j := createTestJournal(t, "", intent)
	path := j.Path()
	if got := filepath.Dir(path); got != filepath.Join(os.Getenv("XDG_STATE_HOME"), "iori", "intents") {
		t.Fatalf("default directory = %s", got)
	}
	for name, want := range map[string]os.FileMode{path: 0600, filepath.Dir(path): 0700} {
		st, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != want {
			t.Fatalf("%s permissions = %o", name, st.Mode().Perm())
		}
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before, testBody) || bytes.Contains(before, []byte("contents must not be saved verbatim")) ||
		!bytes.Contains(before, []byte(intent.IdempotencyKey)) {
		t.Fatal("unexpected journal metadata")
	}
	if _, err := Create(context.Background(), path, newTestIntent(t)); !errors.Is(err, ErrExists) {
		t.Fatalf("existing path error = %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("exclusive creation altered previous artifact: %v", err)
	}
}

func TestJournalLockAndDurableReceipt(t *testing.T) {
	path := filepath.Join(protectedFixtureDir(t), "intent.json")
	intent := newTestIntent(t)
	first := createTestJournal(t, path, intent)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := Open(ctx, path); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("locked open error = %v", err)
	}

	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	receipt := Receipt{OperationID: testOperation, Revision: 4, RequestID: testRequestID}
	if err := first.SaveReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) || after.Mode().Perm() != 0600 {
		t.Fatal("receipt update did not replace the journal with a private file")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel2()
	if _, err := Open(ctx2, path); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("replacement released stable lock: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	record := second.Record()
	if record.Receipt == nil || *record.Receipt != receipt || record.IdempotencyKey != intent.IdempotencyKey ||
		record.BodySHA256 != intent.BodySHA256 {
		t.Fatalf("unexpected resumed record: %+v", record)
	}
	if err := second.SaveReceipt(Receipt{OperationID: testOperation, Revision: 7, RequestID: testRequestID}); err == nil {
		t.Fatal("accepted a receipt with a different revision")
	}
	if got := second.Record().Receipt; got == nil || *got != receipt {
		t.Fatal("receipt changed after rejection")
	}
}

func TestOpenRejectsUnsafeJournalAndMalformedJSON(t *testing.T) {
	path := filepath.Join(protectedFixtureDir(t), "intent.json")
	first := createTestJournal(t, path, newTestIntent(t))
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), path); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("group-accessible journal error = %v", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(path), "linked-intent.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), link); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("symlink error = %v", err)
	}
	parentLink := filepath.Join(protectedFixtureDir(t), "parent-link")
	if err := os.Symlink(filepath.Dir(path), parentLink); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), filepath.Join(parentLink, filepath.Base(path))); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("symlink ancestor error = %v", err)
	}
	var stat unix.Stat_t
	stat.Mode = unix.S_IFREG | 0600
	stat.Uid = uint32(os.Geteuid())
	if !trustedFile(stat) {
		t.Fatal("trusted file fixture is not private and owner-held")
	}
	stat.Uid++
	if trustedFile(stat) {
		t.Fatal("trusted file check accepted a different owner")
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"duplicate key", append([]byte(`{"version":1,`), good[1:]...)},
		{"unknown key", append([]byte(`{"bearer":"must-not-echo",`), good[1:]...)},
		{"trailing value", append(bytes.Clone(good), []byte(` {}`)...)},
		{"oversize", make([]byte, maxRecordBytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, tc.raw, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Open(context.Background(), path); !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("invalid journal error = %v", err)
			}
		})
	}
}

func TestJournalRecoversOnlyItsPrivateStagingLink(t *testing.T) {
	path := filepath.Join(protectedFixtureDir(t), "intent.json")
	first := createTestJournal(t, path, newTestIntent(t))
	stage := filepath.Join(filepath.Dir(path), first.file.stage)
	if err := os.Link(path, stage); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	resumed, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := resumed.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published staging link cleanup error = %v", err)
	}
	if err := os.Link(path, path+"-alias"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), path); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("unexpected hard link error = %v", err)
	}
}

func TestJournalLockUsesCanonicalIntentAcrossFilenames(t *testing.T) {
	path := filepath.Join(protectedFixtureDir(t), "intent.json")
	intent := newTestIntent(t)
	intent.Actor = Actor{SubjectID: "service_account:sva_builder", ClientID: "sak_cli"}
	first := createTestJournal(t, path, intent)
	copyPath := filepath.Join(filepath.Dir(path), "copy.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copyPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := Open(ctx, copyPath); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("same intent through another filename bypassed its lock: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	alias, err := Open(context.Background(), copyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer alias.Close()
	if alias.Record().Actor != intent.Actor {
		t.Fatal("service account identity changed after reopening")
	}
}

func TestJournalConflictRetainsKeyAndOnlyAllowedCorrelation(t *testing.T) {
	for _, reason := range []string{"SPEC_CONFLICT", "ASSIGNMENT_CONFLICT"} {
		t.Run(reason, func(t *testing.T) {
			path := filepath.Join(protectedFixtureDir(t), "intent.json")
			intent := newTestIntent(t)
			j := createTestJournal(t, path, intent)
			if err := j.SaveAttempt(Attempt{Conflict: reason, RequestID: "raw-sensitive-response"}); !errors.Is(err, ErrInvalidAttempt) {
				t.Fatalf("invalid correlation error = %v", err)
			}
			conflict := Attempt{Conflict: reason, RequestID: testRequestID}
			if err := j.SaveAttempt(conflict); err != nil {
				t.Fatal(err)
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			resumed, err := Open(context.Background(), path)
			if err != nil {
				t.Fatal(err)
			}
			defer resumed.Close()
			if record := resumed.Record(); record.Attempt == nil || *record.Attempt != conflict || record.IdempotencyKey != intent.IdempotencyKey {
				t.Fatal("saved conflict did not preserve the original intent")
			}
		})
	}
}

func TestJournalReplaySpellingAndBodyBinding(t *testing.T) {
	intent := newTestIntent(t)
	if err := intent.CheckIdentity(testOrigin, intent.Actor); err != nil {
		t.Fatal(err)
	}
	if err := intent.CheckIdentity(testOrigin, Actor{SubjectID: intent.Actor.SubjectID, ClientID: "uoc_other"}); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("different client error = %v", err)
	}
	if err := intent.CheckIdentity(testOrigin, Actor{SubjectID: "user:usr_other", ClientID: intent.Actor.ClientID}); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("different subject error = %v", err)
	}
	if err := intent.CheckIdentity("https://elsewhere.example", intent.Actor); !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("different origin error = %v", err)
	}
	if err := intent.CheckBody(intent.Target, testBody); err != nil {
		t.Fatal(err)
	}
	if err := intent.CheckBody(intent.Target, []byte(`{"changed":true}`)); !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("different body error = %v", err)
	}
	other := intent.Target
	other.ProjectID = "prj_other"
	if err := intent.CheckBody(other, testBody); !errors.Is(err, ErrBodyMismatch) {
		t.Fatalf("different target error = %v", err)
	}
}

func protectedFixtureDir(t *testing.T) string {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	physical, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return physical
}
