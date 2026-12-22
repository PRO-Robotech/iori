// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/PRO-Robotech/iori/internal/testfs"
)

func TestJobFenceCreateAuditFileSelectsUnambiguousKnownDispatch(t *testing.T) {
	event := fenceAuditEvent(t, http.StatusConflict)
	final := fenceAuditJSON(t, event)
	event["stage"] = "RequestReceived"
	early := fenceAuditJSON(t, event)
	event["requestReceivedTimestamp"] = "2026-12-13T10:00:00.0Z"
	second := fenceAuditJSON(t, event)
	event["stage"] = "Panic"
	panicked := fenceAuditJSON(t, event)
	event["stage"], event["user"] = "ResponseComplete", map[string]any{"username": "other", "uid": "other-uid"}
	spoofed := fenceAuditJSON(t, event)
	event["auditID"] = testFenceCandidate
	unrelated := fenceAuditJSON(t, event)

	for _, tc := range []struct {
		name string
		rows [][]byte
		want error
	}{
		{"terminal with earlier stage and unrelated callers", [][]byte{early, spoofed, unrelated, final}, nil},
		{"terminal alone", [][]byte{final}, nil},
		{"earlier stage only", [][]byte{early}, ErrUnavailable},
		{"other caller with same ID", [][]byte{spoofed}, ErrUnavailable},
		{"second dispatch in progress", [][]byte{early, second, final}, ErrInvalidJobFenceCreateAudit},
		{"early stage from another request", [][]byte{second, final}, ErrUnavailable},
		{"ambiguous terminal records", [][]byte{final, final}, ErrInvalidJobFenceCreateAudit},
		{"panicked dispatch", [][]byte{panicked, final}, ErrInvalidJobFenceCreateAudit},
		{"malformed record", [][]byte{final, []byte(`{"auditID":`)}, ErrInvalidJobFenceCreateAudit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(testfs.PrivateDir(t), "audit.jsonl")
			raw := bytes.Join(append(tc.rows, nil), []byte{'\n'})
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			source, err := NewJobFenceCreateAuditFile(path)
			if err != nil {
				t.Fatal(err)
			}
			got, err := source.ReadJobFenceCreateAudit(t.Context(), testFenceAuditID, testFenceWriter, testFenceWriterUID)
			if !errors.Is(err, tc.want) || tc.want == nil && !bytes.Equal(got, final) || tc.want != nil && len(got) != 0 {
				t.Fatalf("selected record %s, err %v", got, err)
			}
		})
	}
}

func TestJobFenceCreateAuditFileRejectsIncompleteOrUntrustedSink(t *testing.T) {
	path := filepath.Join(testfs.PrivateDir(t), "audit.jsonl")
	source, err := NewJobFenceCreateAuditFile(path)
	if err != nil {
		t.Fatal(err)
	}
	event := fenceAuditJSON(t, fenceAuditEvent(t, http.StatusConflict))
	if err := os.WriteFile(path, event, 0600); err != nil {
		t.Fatal(err)
	}
	if raw, err := source.ReadJobFenceCreateAudit(t.Context(), testFenceAuditID, testFenceWriter, testFenceWriterUID); !errors.Is(err, ErrInvalidJobFenceCreateAudit) || raw != nil {
		t.Fatalf("accepted a partial record: %s, %v", raw, err)
	}
	if err := os.WriteFile(path, append(event, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if raw, err := source.ReadJobFenceCreateAudit(t.Context(), testFenceAuditID, testFenceWriter, testFenceWriterUID); !errors.Is(err, ErrUnavailable) || raw != nil {
		t.Fatalf("accepted a world-writable sink: %s, %v", raw, err)
	}
}
