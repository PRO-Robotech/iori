// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package guardtiming

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestProtectedFailureHasClosedFieldsAndNoRequestData(t *testing.T) {
	type key struct{}
	const marker = "private-request-value"
	ctx, cancel := context.WithDeadline(context.WithValue(t.Context(), key{}, marker), time.Now().Add(-time.Second))
	defer cancel()
	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	defer slog.SetDefault(previous)

	seen := make(map[string]bool)
	for step := ProtectedStep(0); step < protectedStepCount; step++ {
		out.Reset()
		ProtectedFailure(ctx, marker, step, time.Now().Add(-time.Millisecond))
		var row map[string]any
		if err := json.Unmarshal(out.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		name := protectedSteps[step]
		if name == "" || seen[name] || row["purpose"] != "unknown" || row["stage"] != name || row["outcome"] != "deadline" ||
			row["bounded"] != true || row["remaining_us"] != float64(0) || row["elapsed_us"].(float64) < 1000 ||
			row["level"] != "WARN" || row["msg"] != "Iori protected Vault request failed" {
			t.Fatalf("bad observation for step %d", step)
		}
		seen[name] = true
		for k := range row {
			switch k {
			case "time", "level", "msg", "purpose", "stage", "outcome", "bounded", "remaining_us", "elapsed_us":
			default:
				t.Fatalf("unexpected field %q", k)
			}
		}
		if bytes.Contains(out.Bytes(), []byte(marker)) {
			t.Fatal("request field reached the protected log")
		}
	}
	out.Reset()
	for _, purpose := range []vaultkv.Purpose{vaultkv.PurposeWrite, vaultkv.PurposeRecover, vaultkv.PurposeRead, vaultkv.PurposeReference} {
		out.Reset()
		ProtectedFailure(ctx, purpose, GuardProjection, time.Now())
		var row map[string]any
		if err := json.Unmarshal(out.Bytes(), &row); err != nil || row["purpose"] != string(purpose) {
			t.Fatalf("missing purpose %q", purpose)
		}
	}
	out.Reset()
	ProtectedFailure(ctx, vaultkv.PurposeRecover, protectedStepCount, time.Now())
	if out.Len() != 0 {
		t.Fatal("unknown diagnostic stage was recorded")
	}
}

func TestProtectedOwnerACLReasonIsRequestLocalAndFirstFailureWins(t *testing.T) {
	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	defer slog.SetDefault(previous)

	left, right := WithOwnerACLReason(t.Context()), WithOwnerACLReason(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		RecordOwnerACLReason(left, ownerACLReasonCount)
		RecordOwnerACLReason(left, OwnerACLDigestMismatch)
		RecordOwnerACLReason(left, OwnerACLCapabilityMissing)
	}()
	RecordOwnerACLReason(right, OwnerACLJournalUnavailable)
	<-done
	for _, tc := range []struct {
		ctx    context.Context
		step   ProtectedStep
		reason string
	}{
		{left, OwnerACL, "digest_mismatch"},
		{right, OwnerACL, "journal_unavailable"},
		{left, OwnerHead, ""},
		{t.Context(), OwnerACL, ""},
		{WithOwnerACLReason(t.Context()), OwnerACL, "verification_failed"},
	} {
		out.Reset()
		ProtectedFailure(tc.ctx, vaultkv.PurposeRead, tc.step, time.Now())
		var row map[string]any
		if err := json.Unmarshal(out.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		reason, present := row["reason"]
		if present != (tc.reason != "") || (present && reason != tc.reason) {
			t.Fatalf("reason for step %d = %v, want %q", tc.step, reason, tc.reason)
		}
	}
}
