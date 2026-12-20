//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestOpenBaoNativeAuditProjectionPreservesObserverProof(t *testing.T) {
	f, p, path := newOpenBaoAuditProjectionFixture(t)
	const private = "raw token and auxiliary secret fixture"
	f.records[0] = f.audit(t, "request", f.requestedAt, func(event map[string]any) {
		request := event["request"].(map[string]any)
		request["client_token"] = private
		request["headers"].(map[string]any)["other-header"] = []string{private}
	})
	f.records[1] = f.audit(t, "response", f.completedAt, func(event map[string]any) {
		event["response"].(map[string]any)["data"].(map[string]any)["created_time"] = f.read.CreatedAt.Format(time.RFC3339Nano)
	})
	appendOpenBaoNativeAudit(t, path, auditJSONL(f.records...))
	local, err := NewOpenBaoBindingObserver(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	want, err := local.ObserveApplied(t.Context(), f.order)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.ReadAudit = nil
	f.cfg.ReadAuditProjection = func(ctx context.Context, q OpenBaoAuditProjectionQuery) (OpenBaoAuditProjectionFacts, error) {
		if q != projectionTestQuery(f) {
			t.Fatal("observer widened the order or write window")
		}
		return ReadOpenBaoAuditProjection(ctx, p.policy, q, func(ctx context.Context, request OpenBaoAuditProjectionRequest) (OpenBaoAuditProjectionResponse, error) {
			result, err := p.Project(ctx, request)
			raw, marshalErr := json.Marshal(result)
			if marshalErr != nil || bytes.Contains(raw, []byte(private)) || bytes.Contains(raw, []byte("other-header")) ||
				bytes.Contains(raw, []byte(q.Audit.AccessorHash)) || bytes.Contains(raw, []byte(q.Audit.CorrelationHash)) ||
				bytes.Contains(raw, []byte(q.Audit.Target.Binding.Reference.Path)) {
				t.Fatal("projection exposed fields outside the evidence contract")
			}
			return result, err
		})
	}
	remote, err := NewOpenBaoBindingObserver(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := remote.ObserveApplied(t.Context(), f.order)
	if err != nil || got.Outcome != want.Outcome || got.NativeRequestID != want.NativeRequestID || got.Version != want.Version {
		t.Fatalf("projected evidence changed the durable outcome: %v", err)
	}
	f.read.CurrentVersion = "2"
	if got, err := remote.ObserveApplied(t.Context(), f.order); !errors.Is(err, ErrUnresolvedOpenBaoBinding) || got != (OpenBaoBindingObservation{}) {
		t.Fatal("an audit cut substituted for independent current version readback")
	}
}

func TestOpenBaoNativeAuditProjectionRejectsReplayAndForeignCuts(t *testing.T) {
	f, p, path := newOpenBaoAuditProjectionFixture(t)
	appendOpenBaoNativeAudit(t, path, auditJSONL(f.records...))
	q := projectionTestQuery(f)
	r := projectionTestRequest(q)
	initial, err := p.Project(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	if cut, err := p.Project(t.Context(), r); !errors.Is(err, dborderowner.ErrDenied) || cut != (OpenBaoAuditProjectionResponse{}) {
		t.Fatal("accepted a repeated request challenge")
	}
	for _, tc := range []struct {
		name string
		edit func(*OpenBaoAuditProjectionRequest)
	}{
		{"old request", func(r *OpenBaoAuditProjectionRequest) { r.RequestedAt = r.RequestedAt.Add(-time.Minute) }},
		{"unknown wire version", func(r *OpenBaoAuditProjectionRequest) { r.Version++ }},
		{"wrong order", func(r *OpenBaoAuditProjectionRequest) { r.Query.Order.Key.RequestID = "neighbor" }},
		{"foreign environment", func(r *OpenBaoAuditProjectionRequest) {
			r.Query.Order.Key.Scope.Address.EnvironmentID = "ien-00000000000000002"
		}},
		{"foreign installation", func(r *OpenBaoAuditProjectionRequest) { r.Query.Order.Key.Scope.InstallationID = "foreign" }},
		{"cross namespace", func(r *OpenBaoAuditProjectionRequest) { r.Query.Audit.Source.NamespaceID = "neighbor" }},
		{"rotated device", func(r *OpenBaoAuditProjectionRequest) { r.Query.Audit.Source.DeviceEpoch = brokerTestUID(99) }},
		{"another version", func(r *OpenBaoAuditProjectionRequest) { r.Query.Audit.Target.Binding.Reference.Version = "2" }},
		{"unbounded window", func(r *OpenBaoAuditProjectionRequest) { r.Query.WriteBefore = r.Query.DispatchedAt.Add(time.Minute) }},
		{"before reader opened", func(r *OpenBaoAuditProjectionRequest) { r.Query.DispatchedAt = p.coveredFrom.Add(-time.Nanosecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := projectionTestRequest(q)
			tc.edit(&r)
			if got, err := p.Project(t.Context(), r); !errors.Is(err, dborderowner.ErrDenied) || got != (OpenBaoAuditProjectionResponse{}) {
				t.Fatalf("projection accepted an out-of-scope request: %v", err)
			}
		})
	}
	for _, fault := range []string{"replay", "request digest", "cut coverage", "stale cut", "late request", "version"} {
		t.Run(fault, func(t *testing.T) {
			facts, err := ReadOpenBaoAuditProjection(t.Context(), p.policy, q, func(ctx context.Context, request OpenBaoAuditProjectionRequest) (OpenBaoAuditProjectionResponse, error) {
				cut, err := p.Project(ctx, request)
				if err != nil {
					return cut, err
				}
				switch fault {
				case "replay":
					cut = initial
				case "request digest":
					cut.RequestDigest = initial.RequestDigest
				case "cut coverage":
					cut.CoveredFrom = q.DispatchedAt.Add(time.Nanosecond)
				case "stale cut":
					cut.ObservedAt = request.RequestedAt.Add(-time.Nanosecond)
				case "late request":
					cut.Facts.RequestedAt = q.WriteBefore
				case "version":
					cut.Facts.Version = "2"
				}
				return cut, nil
			})
			if !errors.Is(err, dborderowner.ErrDenied) || facts != (OpenBaoAuditProjectionFacts{}) {
				t.Fatalf("reader granted an unconfirmed cut: %v", err)
			}
		})
	}
}

func TestOpenBaoNativeAuditProjectionRefusesLossOfJournalContinuity(t *testing.T) {
	for _, fault := range []string{"replace", "rewrite", "too large", "restart"} {
		t.Run(fault, func(t *testing.T) {
			f, p, path := newOpenBaoAuditProjectionFixture(t)
			appendOpenBaoNativeAudit(t, path, f.records[0])
			q := projectionTestQuery(f)
			if _, err := p.Project(t.Context(), projectionTestRequest(q)); !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("partial journal produced evidence: %v", err)
			}
			appendOpenBaoNativeAudit(t, path, append([]byte{'\n'}, auditJSONL(f.records[1])...))
			if _, err := p.Project(t.Context(), projectionTestRequest(q)); err != nil {
				t.Fatal(err)
			}
			coveredFrom, observed, err := p.ConfirmCoverage(t.Context())
			if err != nil || coveredFrom != p.coveredFrom || observed.Before(coveredFrom) {
				t.Fatalf("the pinned audit journal has no coverage: %v", err)
			}
			switch fault {
			case "replace":
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, auditJSONL(f.records...), 0600); err != nil {
					t.Fatal(err)
				}
			case "rewrite":
				raw := auditJSONL(f.records...)
				raw[0] = ' '
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "too large":
				if err := os.Truncate(path, maxOpenBaoNativeAuditFile+1); err != nil {
					t.Fatal(err)
				}
			case "restart":
				var err error
				p, err = openOpenBaoNativeAuditProjection(p.policy, func() (*os.File, error) { return openOpenBaoNativeAuditFile(path) })
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = p.Close() })
				// A forged newer dispatch time cannot adopt even intact pre-start bytes.
				q.DispatchedAt = time.Now().UTC()
				q.WriteBefore = q.DispatchedAt.Add(time.Second)
			}
			if fault != "restart" {
				if _, _, err := p.ConfirmCoverage(t.Context()); !errors.Is(err, dborderowner.ErrUnavailable) {
					t.Fatalf("a discontinuous journal retained pre-dispatch coverage: %v", err)
				}
			}
			if result, err := p.Project(t.Context(), projectionTestRequest(q)); !errors.Is(err, dborderowner.ErrUnavailable) || result != (OpenBaoAuditProjectionResponse{}) {
				t.Fatalf("projection survived a continuity loss: %v", err)
			}
		})
	}
}

func newOpenBaoAuditProjectionFixture(t *testing.T) (*bindingObserverFixture, *OpenBaoNativeAuditProjection, string) {
	t.Helper()
	f := bindingObserverFixtureForMode(t, true)
	vault := f.auditSource.Vault
	vault.Namespace = ""
	policy := OpenBaoAuditProjectionPolicy{InstallationID: f.order.Key.Scope.InstallationID, Vault: vault,
		VaultPathPrefix: f.cfg.VaultPathPrefix, DeviceID: f.auditSource.DeviceID, DeviceEpoch: f.auditSource.DeviceEpoch}
	path := filepath.Join(openBaoNativeAuditTestDirectory(t), "events.jsonl")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	p, err := openOpenBaoNativeAuditProjection(policy, func() (*os.File, error) { return openOpenBaoNativeAuditFile(path) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	base := p.coveredFrom.Truncate(time.Microsecond).Add(time.Microsecond)
	f.record.Dispatch.ConsumedAt, f.record.Dispatch.Permit.ExpiresAt = base, base.Add(time.Microsecond)
	f.issuance.IssuedAt, f.issuance.ExpiresAt = base.Add(-time.Microsecond), base.Add(time.Microsecond)
	f.requestedAt, f.completedAt = base, maxOpenBaoAuditTestTime(time.Now().UTC(), base.Add(time.Microsecond))
	f.read.CreatedAt = f.requestedAt
	f.records = [][]byte{f.audit(t, "request", f.requestedAt, nil), f.audit(t, "response", f.completedAt, nil)}
	return f, p, path
}

func maxOpenBaoAuditTestTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func projectionTestQuery(f *bindingObserverFixture) OpenBaoAuditProjectionQuery {
	return OpenBaoAuditProjectionQuery{Audit: openBaoNativeAuditTestQuery(f), Order: f.order, Enrollment: f.issuance.Enrollment,
		DispatchedAt: f.record.Dispatch.ConsumedAt, WriteBefore: f.issuance.ExpiresAt}
}

func projectionTestRequest(q OpenBaoAuditProjectionQuery) OpenBaoAuditProjectionRequest {
	return OpenBaoAuditProjectionRequest{Version: OpenBaoAuditProjectionVersion, Challenge: uuid.NewString(), RequestedAt: time.Now().UTC(), Query: q}
}
