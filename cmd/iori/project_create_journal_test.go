//go:build unix && !aix && !solaris

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const (
	projectJournalTestOperation = "iop00000000000000001"
	projectJournalTestProject   = "prj00000000000000001"
)

func projectJournalFixture(t *testing.T) (string, projectCreateJournalBinding) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(protectedFixtureDir(t))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, ".intent.json"), projectCreateJournalBinding{
		APIOrigin: "https://iori.example", KanameIssuer: "https://kaname.example",
		UserID: "usr00000000000000001", Profile: "current", AccountID: "acc00000000000000001", ProjectName: "my-project",
	}
}

func TestProjectCreateJournalDoesNotResubmitUnknownAttempt(t *testing.T) {
	path, binding := projectJournalFixture(t)
	journal, fresh, err := openProjectCreateJournal(path, binding)
	if err != nil || !fresh {
		t.Fatalf("first open fresh=%v, error=%v", fresh, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode() != 0600 {
		t.Fatalf("dispatch marker was not published privately: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := journal.SaveTicket(projectJournalTestOperation, projectJournalTestProject); !errors.Is(err, errProjectCreateJournalReadOnly) {
		t.Fatalf("closed journal saved a ticket: %v", err)
	}
	journal, fresh, err = openProjectCreateJournal(path, binding)
	if err != nil || fresh {
		t.Fatalf("reopened unknown attempt fresh=%v, error=%v", fresh, err)
	}
	if operation, project := journal.Ticket(); operation != "" || project != "" {
		t.Fatalf("unexpected saved ticket %q, %q", operation, project)
	}
	if err := journal.SaveTicket(projectJournalTestOperation, projectJournalTestProject); !errors.Is(err, errProjectCreateJournalReadOnly) {
		t.Fatalf("reopened journal saved a ticket: %v", err)
	}
}

func TestProjectCreateJournalRecoversOnlyExactTicket(t *testing.T) {
	path, binding := projectJournalFixture(t)
	journal, fresh, err := openProjectCreateJournal(path, binding)
	if err != nil || !fresh {
		t.Fatalf("first open fresh=%v, error=%v", fresh, err)
	}
	if err := journal.SaveTicket(projectJournalTestOperation, ""); !errors.Is(err, errProjectCreateJournalOutcome) {
		t.Fatalf("partial ticket was accepted: %v", err)
	}
	for range 2 {
		if err := journal.SaveTicket(projectJournalTestOperation, projectJournalTestProject); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.SaveTicket("iop00000000000000002", projectJournalTestProject); !errors.Is(err, errProjectCreateJournalOutcome) {
		t.Fatalf("published ticket could change: %v", err)
	}
	if err := journal.SaveRejection(4); !errors.Is(err, errProjectCreateJournalOutcome) {
		t.Fatalf("published ticket could become a rejection: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	resumed, fresh, err := openProjectCreateJournal(path, binding)
	if err != nil || fresh {
		t.Fatalf("saved ticket fresh=%v, error=%v", fresh, err)
	}
	if operation, project := resumed.Ticket(); operation != projectJournalTestOperation || project != projectJournalTestProject {
		t.Fatalf("wrong saved ticket %q, %q", operation, project)
	}

	for _, tc := range []struct {
		name   string
		change func(*projectCreateJournalBinding)
	}{
		{"Iori origin", func(b *projectCreateJournalBinding) { b.APIOrigin = "https://other-iori.example" }},
		{"Kaname issuer", func(b *projectCreateJournalBinding) { b.KanameIssuer = "https://other-kaname.example" }},
		{"user", func(b *projectCreateJournalBinding) { b.UserID = "usr00000000000000002" }},
		{"profile", func(b *projectCreateJournalBinding) { b.Profile = "other" }},
		{"account", func(b *projectCreateJournalBinding) { b.AccountID = "acc00000000000000002" }},
		{"name", func(b *projectCreateJournalBinding) { b.ProjectName = "other-project" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrong := binding
			tc.change(&wrong)
			result, newAttempt, err := openProjectCreateJournal(path, wrong)
			if result != nil || newAttempt || !errors.Is(err, errProjectCreateJournalBinding) {
				t.Fatalf("mismatched invocation accepted: new attempt=%v, error=%v", newAttempt, err)
			}
		})
	}
}

func TestProjectCreateJournalRecoversConfirmedRejection(t *testing.T) {
	path, binding := projectJournalFixture(t)
	journal, fresh, err := openProjectCreateJournal(path, binding)
	if err != nil || !fresh {
		t.Fatalf("first open fresh=%v, error=%v", fresh, err)
	}
	if journal.Rejection() != 0 {
		t.Fatal("unconfirmed submission already had a rejection")
	}
	for _, code := range []int{0, 8, 130} {
		if err := journal.SaveRejection(code); !errors.Is(err, errProjectCreateJournalOutcome) {
			t.Fatalf("invalid rejection code %d was accepted: %v", code, err)
		}
	}
	for range 2 {
		if err := journal.SaveRejection(4); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.SaveRejection(5); !errors.Is(err, errProjectCreateJournalOutcome) {
		t.Fatalf("published rejection could change: %v", err)
	}
	if err := journal.SaveTicket(projectJournalTestOperation, projectJournalTestProject); !errors.Is(err, errProjectCreateJournalOutcome) {
		t.Fatalf("published rejection could become a ticket: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	resumed, fresh, err := openProjectCreateJournal(path, binding)
	if err != nil || fresh || resumed.Rejection() != 4 {
		t.Fatalf("confirmed rejection was lost, fresh=%v, error=%v", fresh, err)
	}
	if operation, project := resumed.Ticket(); operation != "" || project != "" {
		t.Fatalf("a rejected request returned a ticket %q, %q", operation, project)
	}
}

func TestProjectCreateJournalAllowsOnlyOneConcurrentWriter(t *testing.T) {
	path, binding := projectJournalFixture(t)
	type result struct {
		journal *projectCreateJournal
		fresh   bool
		err     error
	}
	const workers = 12
	start := make(chan struct{})
	results := make(chan result, workers)
	for range workers {
		go func() {
			<-start
			journal, fresh, err := openProjectCreateJournal(path, binding)
			results <- result{journal, fresh, err}
		}()
	}
	close(start)
	var winner *projectCreateJournal
	for range workers {
		res := <-results
		if res.err != nil {
			t.Fatal(res.err)
		}
		if res.fresh {
			if winner != nil {
				t.Fatal("more than one caller was allowed to submit")
			}
			winner = res.journal
			continue
		}
		if err := res.journal.SaveTicket(projectJournalTestOperation, projectJournalTestProject); !errors.Is(err, errProjectCreateJournalReadOnly) {
			t.Fatalf("a competing caller gained write access: %v", err)
		}
	}
	if winner == nil {
		t.Fatal("no caller gained the right to submit")
	}
	if err := winner.SaveTicket(projectJournalTestOperation, projectJournalTestProject); err != nil {
		t.Fatal(err)
	}
}

func TestProjectCreateJournalPreservesInvalidExistingFiles(t *testing.T) {
	_, binding := projectJournalFixture(t)
	marker := projectCreateJournalRecord{Version: projectCreateJournalVersion, Binding: binding, DispatchStarted: true}
	valid, err := encodeProjectCreateJournal(marker)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		mode os.FileMode
		want error
	}{
		{"unrelated file", []byte("existing"), 0600, errProjectCreateJournalInvalid},
		{"public file", valid, 0644, errProjectCreateJournalStorage},
		{"read-only file", valid, 0400, errProjectCreateJournalStorage},
		{"duplicate field", append([]byte(`{"version":1,`), valid[1:]...), 0600, errProjectCreateJournalInvalid},
		{"unknown field", append([]byte(`{"bearer":"sentinel",`), valid[1:]...), 0600, errProjectCreateJournalInvalid},
		{"partial result", append(bytes.Clone(valid[:len(valid)-1]), []byte(`,"operationId":"`+projectJournalTestOperation+`"}`)...), 0600, errProjectCreateJournalInvalid},
		{"ambiguous result", append(bytes.Clone(valid[:len(valid)-1]), []byte(`,"operationId":"`+projectJournalTestOperation+`","projectId":"`+projectJournalTestProject+`","rejection":4}`)...), 0600, errProjectCreateJournalInvalid},
		{"invalid rejection", append(bytes.Clone(valid[:len(valid)-1]), []byte(`,"rejection":8}`)...), 0600, errProjectCreateJournalInvalid},
		{"unclaimed marker", bytes.Replace(valid, []byte(`"dispatchStarted":true`), []byte(`"dispatchStarted":false`), 1), 0600, errProjectCreateJournalInvalid},
		{"trailing data", append(bytes.Clone(valid), []byte(` {}`)...), 0600, errProjectCreateJournalInvalid},
		{"oversized file", bytes.Repeat([]byte{' '}, projectCreateJournalLimit+1), 0600, errProjectCreateJournalStorage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, _ := projectJournalFixture(t)
			if err := os.WriteFile(path, tc.raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			journal, fresh, err := openProjectCreateJournal(path, binding)
			if journal != nil || fresh || !errors.Is(err, tc.want) {
				t.Fatalf("unsafe file accepted, fresh=%v, error=%v", fresh, err)
			}
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, tc.raw) {
				t.Fatalf("existing file changed: %v", err)
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		path, _ := projectJournalFixture(t)
		target := filepath.Join(filepath.Dir(path), "target.json")
		if err := os.WriteFile(target, valid, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		journal, fresh, err := openProjectCreateJournal(path, binding)
		if journal != nil || fresh || !errors.Is(err, errProjectCreateJournalStorage) {
			t.Fatalf("symlink accepted, fresh=%v, error=%v", fresh, err)
		}
		if got, err := os.Readlink(path); err != nil || got != target {
			t.Fatalf("existing symlink changed: %v", err)
		}
	})
}

func TestProjectCreateJournalPreservesLocalInterruption(t *testing.T) {
	for _, code := range []int{9, 130} {
		path, binding := projectJournalFixture(t)
		j, send, err := openProjectCreateJournal(path, binding)
		if err != nil || !send || j.SaveLocalStop(code) != nil || j.SaveRejection(4) == nil || j.Close() != nil {
			t.Fatal("failed to record local interruption")
		}
		j, err = resumeProjectCreateJournal(path, binding)
		if err != nil || j.Rejection() != 0 || j.LocalStop() != code || j.SaveTicket(projectJournalTestOperation, projectJournalTestProject) == nil {
			t.Fatal("changed a confirmed local interruption on resume")
		}
	}
}
