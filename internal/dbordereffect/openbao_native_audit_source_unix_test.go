//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestOpenBaoNativeAuditSourceFeedsObserver(t *testing.T) {
	f := newBindingObserverFixture(t)
	const private = "disposable auxiliary audit data"
	opening := f.audit(t, "request", f.requestedAt, func(event map[string]any) {
		request := event["request"].(map[string]any)
		request["client_token"] = private
		request["namespace"].(map[string]any)["auxiliary"] = private
		request["headers"].(map[string]any)["other-header"] = []string{private}
	})
	unrelated := f.audit(t, "response", f.completedAt, func(event map[string]any) {
		request := event["request"].(map[string]any)
		delete(request, "id") // Internal OpenBao operations can omit it.
		delete(request, "headers")
		delete(request, "client_token_accessor")
		delete(event, "auth")
		request["data"] = map[string]string{"unrelated": private}
	})
	internal := f.audit(t, "response", f.completedAt, func(event map[string]any) {
		request := event["request"].(map[string]any)
		request["id"] = "internal-configuration"
		delete(request, "headers")
		delete(request, "client_token_accessor")
		delete(event, "auth")
	})
	s, _ := openBaoNativeAuditFixture(t, f, auditJSONL(opening, unrelated, internal))
	query := openBaoNativeAuditTestQuery(f)
	assertOpenBaoNativeAuditUnavailable(t, s, query)

	response := f.records[1]
	split := len(response) / 2
	appendOpenBaoNativeAudit(t, s.cfg.Path, response[:split])
	assertOpenBaoNativeAuditUnavailable(t, s, query)
	appendOpenBaoNativeAudit(t, s.cfg.Path, auditJSONL(response[split:]))
	batch, err := s.ReadAudit(t.Context(), query)
	if err != nil || !batch.Complete || batch.Source != query.Source || len(batch.Records) != 2 {
		t.Fatalf("exact audit pair unavailable: %v", err)
	}
	for _, record := range batch.Records {
		if bytes.Contains(record, []byte(private)) || bytes.Contains(record, []byte("other-header")) {
			t.Fatal("reader exposed auxiliary audit data")
		}
	}
	f.cfg.ReadAudit = s.ReadAudit
	observer, err := NewOpenBaoBindingObserver(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	found, err := observer.ObserveApplied(t.Context(), f.order)
	if err != nil || found.NativeRequestID != brokerTestNativeID || found.Outcome.Disposition != dborderowner.EffectApplied {
		t.Fatalf("observer could not prove the original native write: %v", err)
	}
}

func TestOpenBaoNativeAuditSourceMatchesPhysicalCreationTime(t *testing.T) {
	for _, offset := range []time.Duration{0, time.Nanosecond} {
		t.Run(offset.String(), func(t *testing.T) {
			f := newBindingObserverFixture(t)
			response := f.audit(t, "response", f.completedAt, func(event map[string]any) {
				data := event["response"].(map[string]any)["data"].(map[string]any)
				data["created_time"] = f.read.CreatedAt.Add(offset).UTC().Format(time.RFC3339Nano)
			})
			source, _ := openBaoNativeAuditFixture(t, f, auditJSONL(f.records[0], response))
			f.cfg.ReadAudit = source.ReadAudit
			observer, err := NewOpenBaoBindingObserver(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			observed, err := observer.ObserveApplied(t.Context(), f.order)
			if offset == 0 && (err != nil || observed.Outcome.Disposition != dborderowner.EffectApplied) {
				t.Fatalf("equal physical creation instants could not be correlated: %v", err)
			}
			if offset != 0 && (!errors.Is(err, ErrUnresolvedOpenBaoBinding) || f.readCount != 1 || observed != (OpenBaoBindingObservation{})) {
				t.Fatalf("a different physical creation instant was not rejected after read-back: %v", err)
			}
		})
	}
}

func TestOpenBaoNativeAuditSourceRejectsAmbiguousEvidence(t *testing.T) {
	tests := []struct {
		name string
		raw  func(*testing.T, *bindingObserverFixture) []byte
	}{
		{"incomplete line", func(_ *testing.T, f *bindingObserverFixture) []byte {
			return append(auditJSONL(f.records...), []byte(`{"type":"request"}`)...)
		}},
		{"blank line", func(_ *testing.T, f *bindingObserverFixture) []byte {
			return append(auditJSONL(f.records...), '\n')
		}},
		{"invalid line after pair", func(_ *testing.T, f *bindingObserverFixture) []byte {
			return auditJSONL(f.records[0], f.records[1], []byte(`{"not":"native"}`))
		}},
		{"oversized line", func(_ *testing.T, f *bindingObserverFixture) []byte {
			return auditJSONL(f.records[0], f.records[1], bytes.Repeat([]byte{' '}, maxOpenBaoBindingAuditRecord+1))
		}},
		{"duplicate response", func(_ *testing.T, f *bindingObserverFixture) []byte {
			return auditJSONL(f.records[0], f.records[1], f.records[1])
		}},
		{"response before request", func(_ *testing.T, f *bindingObserverFixture) []byte {
			return auditJSONL(f.records[1], f.records[0])
		}},
		{"ID conflict before a matching selector", func(t *testing.T, f *bindingObserverFixture) []byte {
			conflict := f.audit(t, "response", f.requestedAt, func(event map[string]any) {
				delete(event, "auth")
				request := event["request"].(map[string]any)
				delete(request, "headers")
				delete(request, "client_token_accessor")
				request["path"] = "different/data/order"
			})
			return auditJSONL(conflict, f.records[0], f.records[1])
		}},
		{"ID conflict after the pair", func(t *testing.T, f *bindingObserverFixture) []byte {
			conflict := f.audit(t, "response", f.completedAt, func(event map[string]any) {
				delete(event, "auth")
				request := event["request"].(map[string]any)
				delete(request, "headers")
				delete(request, "client_token_accessor")
			})
			return auditJSONL(f.records[0], f.records[1], conflict)
		}},
		{"accessor-only record of another native ID", func(t *testing.T, f *bindingObserverFixture) []byte {
			conflict := f.audit(t, "request", f.requestedAt, func(event map[string]any) {
				request := event["request"].(map[string]any)
				request["id"] = brokerTestUID(59)
				delete(request, "headers")
			})
			return auditJSONL(f.records[0], f.records[1], conflict)
		}},
		{"correlation-only record of another native ID", func(t *testing.T, f *bindingObserverFixture) []byte {
			conflict := f.audit(t, "request", f.requestedAt, func(event map[string]any) {
				delete(event, "auth")
				event["error"] = "permission denied"
				request := event["request"].(map[string]any)
				request["id"] = brokerTestUID(59)
				delete(request, "client_token_accessor")
			})
			return auditJSONL(f.records[0], f.records[1], conflict)
		}},
		{"request and response IDs differ", func(t *testing.T, f *bindingObserverFixture) []byte {
			response := f.audit(t, "response", f.completedAt, func(event map[string]any) {
				event["request"].(map[string]any)["id"] = brokerTestUID(59)
			})
			return auditJSONL(f.records[0], response)
		}},
		{"native ID was copied from broker ID", func(t *testing.T, f *bindingObserverFixture) []byte {
			copyID := func(event map[string]any) {
				event["request"].(map[string]any)["id"] = f.record.Dispatch.RequestID
			}
			return auditJSONL(f.audit(t, "request", f.requestedAt, copyID), f.audit(t, "response", f.completedAt, copyID))
		}},
		{"correlation header aliases", func(t *testing.T, f *bindingObserverFixture) []byte {
			opening := f.audit(t, "request", f.requestedAt, func(event map[string]any) {
				request := event["request"].(map[string]any)
				request["headers"].(map[string]any)[OpenBaoEffectRequestHeader] = []string{f.issuance.CorrelationHash}
			})
			return auditJSONL(opening, f.records[1])
		}},
		{"duplicate JSON keys", func(_ *testing.T, f *bindingObserverFixture) []byte {
			invalid := bytes.Replace(f.records[0], []byte(`"type":"request"`), []byte(`"type":"request","type":"request"`), 1)
			return auditJSONL(invalid, f.records[1])
		}},
		{"raw DSN", func(t *testing.T, f *bindingObserverFixture) []byte {
			opening := f.audit(t, "request", f.requestedAt, func(event map[string]any) {
				request := event["request"].(map[string]any)
				request["data"].(map[string]any)["data"].(map[string]any)["dsn"] = "unhashed"
			})
			return auditJSONL(opening, f.records[1])
		}},
		{"request payload differs in response", func(t *testing.T, f *bindingObserverFixture) []byte {
			response := f.audit(t, "response", f.completedAt, func(event map[string]any) {
				request := event["request"].(map[string]any)
				request["data"].(map[string]any)["data"].(map[string]any)["dsn"] = testAuditHash("4")
			})
			return auditJSONL(f.records[0], response)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newBindingObserverFixture(t)
			s, _ := openBaoNativeAuditFixture(t, f, test.raw(t, f))
			assertOpenBaoNativeAuditUnavailable(t, s, openBaoNativeAuditTestQuery(f))
		})
	}
}

func TestOpenBaoNativeAuditSourceRejectsFileChanges(t *testing.T) {
	for _, test := range []string{"inode replacement", "rewritten prefix", "truncation", "sparse gap", "oversize"} {
		t.Run(test, func(t *testing.T) {
			f := newBindingObserverFixture(t)
			raw := auditJSONL(f.records...)
			s, path := openBaoNativeAuditFixture(t, f, raw)
			switch test {
			case "inode replacement":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "rewritten prefix":
				rewrite := bytes.Replace(raw, []byte(`"operation":"create"`), []byte(`"operation":"update"`), 1)
				if err := os.WriteFile(path, rewrite, 0600); err != nil {
					t.Fatal(err)
				}
			case "truncation":
				if err := os.Truncate(path, int64(len(raw)-1)); err != nil {
					t.Fatal(err)
				}
			case "sparse gap":
				if err := os.Truncate(path, int64(len(raw)+32)); err != nil {
					t.Fatal(err)
				}
				appendOpenBaoNativeAudit(t, path, auditJSONL(f.records...))
			case "oversize":
				if err := os.Truncate(path, maxOpenBaoNativeAuditFile+1); err != nil {
					t.Fatal(err)
				}
			}
			query := openBaoNativeAuditTestQuery(f)
			assertOpenBaoNativeAuditUnavailable(t, s, query)
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			assertOpenBaoNativeAuditUnavailable(t, s, query)
		})
	}
}

func TestOpenBaoNativeAuditSourceRefusesUnsafeFile(t *testing.T) {
	for _, test := range []string{"symlink", "hard link", "permissive mode", "directory symlink", "FIFO"} {
		t.Run(test, func(t *testing.T) {
			f := newBindingObserverFixture(t)
			dir := openBaoNativeAuditTestDirectory(t)
			path := filepath.Join(dir, "audit.jsonl")
			existing := filepath.Join(dir, "existing")
			if err := os.WriteFile(existing, auditJSONL(f.records...), 0600); err != nil {
				t.Fatal(err)
			}
			var err error
			switch test {
			case "symlink":
				err = os.Symlink(existing, path)
			case "hard link":
				err = os.Link(existing, path)
			case "permissive mode":
				// Creation may mask group-read under a private umask.
				path = existing
				err = os.Chmod(path, 0640)
			case "directory symlink":
				parent := filepath.Join(dir, "symlink")
				err = os.Symlink(dir, parent)
				path = filepath.Join(parent, "existing")
			case "FIFO":
				err = unix.Mkfifo(path, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			s, err := NewOpenBaoNativeAuditSource(OpenBaoNativeAuditSourceConfig{
				Source: f.auditSource, VaultPathPrefix: f.cfg.VaultPathPrefix, Path: path,
			})
			if s != nil || !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatal("reader opened an unsafe audit location")
			}
		})
	}
}

func TestOpenBaoNativeAuditSourcePinsQueryAndLifetime(t *testing.T) {
	f := newBindingObserverFixture(t)
	s, _ := openBaoNativeAuditFixture(t, f, auditJSONL(f.records...))
	query := openBaoNativeAuditTestQuery(f)
	for _, mutate := range []func(*OpenBaoBindingAuditQuery){
		func(q *OpenBaoBindingAuditQuery) { q.Source.DeviceEpoch = brokerTestUID(44) },
		func(q *OpenBaoBindingAuditQuery) { q.Target.Vault.Namespace = "other/owner" },
		func(q *OpenBaoBindingAuditQuery) { q.Target.Binding.Reference.Path += "-alternate" },
		func(q *OpenBaoBindingAuditQuery) { q.Target.Binding.Reference.Version = "2" },
		func(q *OpenBaoBindingAuditQuery) { q.BrokerRequestID = "untrusted" },
		func(q *OpenBaoBindingAuditQuery) { q.AccessorHash = "secret" },
	} {
		foreign := query
		mutate(&foreign)
		batch, err := s.ReadAudit(t.Context(), foreign)
		if batch.Complete || len(batch.Records) != 0 || !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatal("invalid query reached the journal")
		}
	}
	s.gate <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	batch, err := s.ReadAudit(ctx, query)
	<-s.gate
	if batch.Complete || !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatal("contended read ignored its deadline")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	assertOpenBaoNativeAuditUnavailable(t, s, query)
}

func auditJSONL(records ...[]byte) []byte {
	return append(bytes.Join(records, []byte{'\n'}), '\n')
}

func openBaoNativeAuditTestQuery(f *bindingObserverFixture) OpenBaoBindingAuditQuery {
	return OpenBaoBindingAuditQuery{Source: f.auditSource, Target: f.target, BrokerRequestID: f.record.Dispatch.RequestID,
		AccessorHash: f.issuance.AccessorHash, CorrelationHash: f.issuance.CorrelationHash}
}

func openBaoNativeAuditFixture(t *testing.T, f *bindingObserverFixture, raw []byte) (*OpenBaoNativeAuditSource, string) {
	t.Helper()
	path := filepath.Join(openBaoNativeAuditTestDirectory(t), "audit.jsonl")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewOpenBaoNativeAuditSource(OpenBaoNativeAuditSourceConfig{
		Source: f.auditSource, VaultPathPrefix: f.cfg.VaultPathPrefix, Path: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func openBaoNativeAuditTestDirectory(t *testing.T) string {
	t.Helper()
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	return directory
}

func appendOpenBaoNativeAudit(t *testing.T, path string, raw []byte) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.Write(raw)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatal("could not append audit fixture")
	}
}

func assertOpenBaoNativeAuditUnavailable(t *testing.T, s *OpenBaoNativeAuditSource, query OpenBaoBindingAuditQuery) {
	t.Helper()
	batch, err := s.ReadAudit(t.Context(), query)
	if batch.Complete || len(batch.Records) != 0 || !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("ambiguous audit evidence did not fail closed: %v", err)
	}
}
