//go:build unix && !aix && !solaris

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

func TestManagedHTTPSAdmissionUsesPrivateJournalForDurableRecords(t *testing.T) {
	for _, mode := range []struct {
		name      string
		auditless bool
	}{{"audit", false}, {"auditless", true}} {
		t.Run(mode.name, func(t *testing.T) {
			f := newHTTPSAdmissionFixtureMode(t, mode.auditless)
			volume := f.config.StateDirectory
			if err := os.Chmod(volume, 0770); err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(volume, "journal")
			if err := os.Mkdir(journal, 0700); err != nil {
				t.Fatal(err)
			}
			f.config.StateDirectory = journal
			if h, err := NewManagedHTTPSAdmission(f.config); h != nil || !errors.Is(err, kubeobserve.ErrManagedHTTPSReceipt) {
				t.Fatalf("ordinary path accepted a group-writable volume: %v", err)
			}
			var descriptors []*os.File
			f.config.OpenJournal = func(path string) (*os.File, error) {
				if path != journal {
					t.Fatalf("requested journal path %q, want %q", path, journal)
				}
				fd, err := trustedfile.OpenJournalVolume(volume, false, 0, os.Geteuid())
				if err == nil {
					descriptors = append(descriptors, fd)
				}
				return fd, err
			}
			h := f.open(t)
			finish := f.begin(t, h)
			defer finish()
			for range 2 {
				if out := f.serve(t, h); !out.Allowed {
					t.Fatalf("denied the exact prepared CREATE: %+v", out)
				}
			}
			finish()

			restarted := f.open(t)
			if mode.auditless {
				if uid, err := restarted.ReadCreateCandidate(t.Context(), f.attempt); err != nil || uid != kubeobserve.UID(httpsObjectUID) {
					t.Fatalf("lost candidate through the journal after restart: %q, %v", uid, err)
				}
				decision := filepath.Join(journal, h.decisionName(f.attempt.AuditID))
				if err := os.Rename(decision, decision+".saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Base(decision)+".saved", decision); err != nil {
					t.Fatal(err)
				}
				if uid, err := restarted.ReadCreateCandidate(t.Context(), f.attempt); uid != "" || !errors.Is(err, kubeobserve.ErrManagedHTTPSPending) {
					t.Fatalf("accepted a symlink as a durable decision: %q, %v", uid, err)
				}
			} else {
				f.rawAudit = marshalHTTPSAdmissionTest(t, f.auditEvent(http.StatusCreated))
				audit := restarted.Audit()
				if _, err := audit.Read(t.Context(), f.attempt.AuditID, audit.Writer, audit.WriterUID); err != nil {
					t.Fatalf("lost the admitted candidate's audit after restart: %v", err)
				}
			}
			for _, fd := range descriptors {
				if _, err := fd.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Errorf("journal descriptor retained after its operation: %v", err)
					_ = fd.Close()
				}
			}
		})
	}
}

func TestManagedHTTPSAdmissionNeverFallsBackFromJournalOpener(t *testing.T) {
	f := newHTTPSAdmissionFixture(t)
	var invalid *os.File
	deny := false
	f.config.OpenJournal = func(path string) (*os.File, error) {
		fd, err := trustedfile.OpenDirectory(path)
		if err != nil || !deny {
			return fd, err
		}
		invalid = fd
		return fd, trustedfile.ErrUnsafe
	}
	h := f.open(t)
	if _, err := h.WriterCredentials(f.ctx); err != nil {
		t.Fatal(err)
	}
	deny = true
	if finish, err := h.BeginCreate(f.ctx, f.attempt); finish != nil || !errors.Is(err, kubeobserve.ErrManagedHTTPSPending) {
		t.Fatalf("armed creation after the journal opener denied access: %v", err)
	}
	if invalid == nil {
		t.Fatal("admission did not call the journal opener")
	}
	if _, err := invalid.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("retained a descriptor returned with an error: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(f.config.StateDirectory, h.armingName(f.attempt.AuditID))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("arming unexpectedly written through the ordinary path: %v", err)
	}
}

func TestManagedHTTPSAdmissionRejectsNonPrivateJournalDescriptor(t *testing.T) {
	f := newHTTPSAdmissionFixture(t)
	public := t.TempDir()
	if err := os.Chmod(public, 0755); err != nil {
		t.Fatal(err)
	}
	fd, err := os.Open(public)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fd.Close() })
	f.config.OpenJournal = func(string) (*os.File, error) { return fd, nil }
	if h, err := NewManagedHTTPSAdmission(f.config); h != nil || !errors.Is(err, kubeobserve.ErrManagedHTTPSReceipt) {
		t.Fatalf("accepted a journal directory with public permissions: %v", err)
	}
	if _, err := fd.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("retained a nonprivate journal descriptor: %v", err)
	}
}
