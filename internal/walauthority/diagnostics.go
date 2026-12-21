// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	walConnectionRequested = iota + 1
	walDNSStarted
	walDNSDone
	walTCPStarted
	walTCPConnected
	walConnectionAcquired
	walRequestWritten
	walResponseStarted
)

const ownerActivityInterval = 30 * time.Second

type walPhaseCounts struct{ open, confirm uint64 }

// OwnerActivity counts in-scope Kind verification attempts by verified role
// and phase. The zero value is ready for use and holds at most one counter
// pair per fixed role.
type OwnerActivity struct {
	mu     sync.Mutex
	counts map[string]walPhaseCounts
}

func (a *OwnerActivity) record(role, phase string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.counts == nil {
		a.counts = make(map[string]walPhaseCounts)
	}
	counts := a.counts[role]
	if phase == openPhase || phase == contractOpenPhase {
		counts.open++
	} else {
		counts.confirm++
	}
	a.counts[role] = counts
}

// StartLogging publishes completed, nonempty windows on the operator log.
// The returned function stops and joins the logger.
func (a *OwnerActivity) StartLogging(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		windowStart := time.Now()
		ticks := time.NewTicker(ownerActivityInterval)
		defer ticks.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticks.C:
				if ctx.Err() != nil {
					return
				}
				windowStart = a.logWindow(ctx, windowStart)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func (a *OwnerActivity) logWindow(ctx context.Context, started time.Time) time.Time {
	a.mu.Lock()
	ended, counts := time.Now(), a.counts
	a.counts = nil
	a.mu.Unlock()
	if len(counts) == 0 || ctx.Err() != nil {
		return ended
	}
	roles := make([]slog.Attr, 0, len(counts))
	for role, count := range counts {
		roles = append(roles, slog.Attr{Key: role, Value: slog.GroupValue(slog.Uint64("open", count.open), slog.Uint64("confirm", count.confirm))})
	}
	slices.SortFunc(roles, func(a, b slog.Attr) int { return cmp.Compare(a.Key, b.Key) })
	slog.LogAttrs(ctx, slog.LevelInfo, "WAL verification activity",
		slog.Time("window_end", ended.UTC()), slog.Int64("window_ms", ended.Sub(started).Milliseconds()),
		slog.Attr{Key: "by_role", Value: slog.GroupValue(roles...)})
	return ended
}

type walHTTPTrace struct {
	// net/http callbacks can overlap or arrive after the exchange returns.
	mu         sync.Mutex
	last       int
	dnsStarted time.Time
	dnsDone    time.Time
	dnsFailed  bool
}

func (t *walHTTPTrace) withContext(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn:      func(string) { t.reached(walConnectionRequested) },
		DNSStart:     func(httptrace.DNSStartInfo) { t.startDNS() },
		DNSDone:      func(info httptrace.DNSDoneInfo) { t.finishDNS(info.Err != nil) },
		ConnectStart: func(string, string) { t.reached(walTCPStarted) },
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				t.reached(walTCPConnected)
			}
		},
		GotConn: func(httptrace.GotConnInfo) { t.reached(walConnectionAcquired) },
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				t.reached(walRequestWritten)
			}
		},
		GotFirstResponseByte: func() { t.reached(walResponseStarted) },
	})
}

func (t *walHTTPTrace) reached(stage int) {
	t.mu.Lock()
	t.last = max(t.last, stage)
	t.mu.Unlock()
}

func (t *walHTTPTrace) startDNS() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dnsStarted.IsZero() {
		t.dnsStarted = time.Now()
		t.last = max(t.last, walDNSStarted)
	}
}

func (t *walHTTPTrace) finishDNS(failed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// Keep the first lookup's timings and result even if dialing is retried.
	if !t.dnsStarted.IsZero() && t.dnsDone.IsZero() {
		t.dnsDone = time.Now()
		t.dnsFailed = failed
		t.last = max(t.last, walDNSDone)
	}
}

func (t *walHTTPTrace) failureDetails(stage string, status int, err error, exchangeStarted time.Time) (string, []slog.Attr) {
	t.mu.Lock()
	failedAt := time.Now()
	last, dnsStarted, dnsDone, dnsFailed := t.last, t.dnsStarted, t.dnsDone, t.dnsFailed
	t.mu.Unlock()

	if stage == "http_exchange" {
		stage = walHTTPFailureStage(last, status, err, dnsFailed)
	}
	if dnsStarted.IsZero() {
		return stage, nil
	}
	attrs := []slog.Attr{slog.Int64("dns_started_after_ms", dnsStarted.Sub(exchangeStarted).Milliseconds())}
	if dnsDone.IsZero() {
		return stage, append(attrs, slog.String("dns_state", "pending"),
			slog.Int64("dns_pending_ms", failedAt.Sub(dnsStarted).Milliseconds()))
	}
	state := "succeeded"
	if dnsFailed {
		state = "failed"
	}
	return stage, append(attrs, slog.String("dns_state", state),
		slog.Int64("dns_duration_ms", dnsDone.Sub(dnsStarted).Milliseconds()))
}

func walHTTPFailureStage(last, status int, err error, dnsFailed bool) string {
	switch {
	case status != 0 && status != http.StatusOK:
		return "owner_http_status"
	case errors.Is(err, errInvalidResponse):
		return "response_envelope"
	}
	switch last {
	case walConnectionRequested:
		return "connection_requested"
	case walDNSStarted:
		return "dns_started"
	case walDNSDone:
		if dnsFailed {
			return "dns_failed"
		}
		return "dns_succeeded"
	case walTCPStarted:
		return "tcp_connect_started"
	case walTCPConnected:
		return "tcp_connected"
	case walConnectionAcquired:
		return "connection_acquired"
	case walRequestWritten:
		return "request_written"
	case walResponseStarted:
		return "response_started"
	default:
		return "http_exchange_setup"
	}
}

func logWALClientFailure(logger *slog.Logger, parent, call context.Context, packet wireRequest, stage string, status int, started time.Time, dns []slog.Attr) {
	operation, operationStarted := store.WALOperationFromContext(parent)
	attrs := []slog.Attr{
		slog.String("phase", packet.Phase),
		slog.String("stage", stage),
		slog.String("parent_context", walContextState(parent)),
		slog.String("call_context", walContextState(call)),
		slog.Int64("elapsed_ms", time.Since(started).Milliseconds()),
		slog.Int64("budget_ms", walBudgetAt(call, started)),
	}
	if _, bounded := parent.Deadline(); bounded {
		attrs = append(attrs, slog.Int64("parent_budget_ms", walBudgetAt(parent, started)))
	}
	if operation != "" {
		attrs = append(attrs, slog.String("operation", operation),
			slog.Int64("operation_elapsed_before_wal_ms", started.Sub(operationStarted).Milliseconds()))
	}
	if traceID := access.TraceIDFromContext(parent); validWALTraceID(traceID) {
		attrs = append(attrs, slog.String("request_id", traceID))
	}
	if packet.RequestID != "" {
		attrs = append(attrs, slog.String("wal_request_ref", walRequestReference(packet.RequestID)))
	}
	if status != 0 {
		attrs = append(attrs, slog.Int("http_status", status))
	}
	logger.LogAttrs(call, slog.LevelWarn, "WAL client verification unavailable", append(attrs, dns...)...)
}

func logWALOwnerFailure(ctx context.Context, packet wireRequest, stage string, started time.Time) {
	contextState := walContextState(ctx)
	slog.WarnContext(ctx, "WAL verification unavailable", "phase", packet.Phase, "stage", stage,
		"elapsed_ms", time.Since(started).Milliseconds(), "expired", contextState != "active",
		"verification_context", contextState, "wal_request_ref", walRequestReference(packet.RequestID))
}

func validWALTraceID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.Version() == 4 && id.Variant() == uuid.RFC4122 && id.String() == value
}

func walRequestReference(id string) string {
	// Hash the peer-controlled wire ID to correlate the two operator logs.
	hash := sha256.Sum256([]byte(id))
	return hex.EncodeToString(hash[:16])
}

func walBudgetAt(ctx context.Context, start time.Time) int64 {
	deadline, _ := ctx.Deadline()
	return max(0, deadline.Sub(start).Milliseconds())
}

func walContextState(ctx context.Context) string {
	if ctx.Err() == context.Canceled {
		return "canceled"
	}
	if verificationExpired(ctx) {
		return "deadline_exceeded"
	}
	return "active"
}
