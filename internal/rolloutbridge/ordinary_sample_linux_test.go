// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package rolloutbridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func newPinnedOrdinarySampleTestHandler(pin OrdinarySamplePin, callerURI string, timeout time.Duration,
	begin func(context.Context) (nativeSampleBracket, error),
) (http.Handler, error) {
	return newScopedOrdinarySampleHandler(callerURI, timeout, func(want OrdinarySamplePin) bool { return want == pin },
		func(ctx context.Context, _ OrdinarySamplePin, _ statusevidence.Scope) (nativeSampleBracket, string, error) {
			bracket, err := begin(ctx)
			return bracket, "opening_proof", err
		})
}

func TestOrdinarySampleTransportRequiresPinnedPeerFenceAndUnusedWindow(t *testing.T) {
	nativeScope, request := nativeSampleFixture()
	nativeScope.ComponentID = "app"
	request.ProtectedTargets, request.Fence.TargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{
		{Kind: "workloads", TargetID: nativeScope.EvidenceTargetID},
	})
	pin := OrdinarySamplePin{InstallationID: nativeScope.Route.InstallationID, Address: nativeScope.Route.Address,
		TargetID: nativeScope.EvidenceTargetID, ComponentID: nativeScope.ComponentID}
	bracket := nativeBracketFixture(nativeScope, request)
	var ready atomic.Bool
	var calls atomic.Int32
	bracket.finish = func(ctx context.Context, at time.Time) (workloadobservation.SnapshotReceipt, error) {
		calls.Add(1)
		deadline, ok := ctx.Deadline()
		if !ok || deadline.After(bracket.expiresAt) {
			t.Error("publication can outlive the observation window")
		}
		return nativeReceiptFixture(nativeScope, request, at), nil
	}
	handler, err := newPinnedOrdinarySampleTestHandler(pin, controller, 0, func(context.Context) (nativeSampleBracket, error) {
		if !ready.Load() {
			return nativeSampleBracket{}, workloadobservation.ErrLaunchUnavailable
		}
		return bracket, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	material := testCredentials(t)
	server := material.serve(t, material.observer, handler, 0)
	client, err := NewOrdinarySampleClient(material.config(server, observerPeer, material.controller), pin)
	if err != nil {
		t.Fatal(err)
	}
	post := func(input ordinarySampleRequest, peer tls.Certificate) int {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return material.postRawWithPeer(t, server, OrdinarySamplePath, tls.VersionTLS13, peer, string(raw))
	}
	begin := ordinarySampleRequest{Version: wireVersion, Binding: ordinaryBinding(pin, bracket.scope)}
	if status := post(begin, material.workload); status != http.StatusForbidden {
		t.Fatalf("foreign peer returned HTTP %d", status)
	}
	foreign := begin
	foreign.Binding.Address.ProjectID = "foreign-project"
	if status := post(foreign, material.controller); status != http.StatusForbidden {
		t.Fatalf("foreign project returned HTTP %d", status)
	}
	if status := post(begin, material.controller); status != http.StatusServiceUnavailable {
		t.Fatalf("workload without a ready instance returned HTTP %d", status)
	}
	if window, err := client.Begin(t.Context(), pin, bracket.scope); !errors.Is(err, ErrOrdinaryOpeningUnavailable) || window.ID != "" {
		t.Fatalf("unready workload returned window %+v, error %v", window, err)
	}
	if _, err := client.Finish(t.Context(), pin, bracket.scope, "unopened-window", bracket.notBefore); !errors.Is(err, ErrOrdinaryObservationUnavailable) || calls.Load() != 0 {
		t.Fatalf("finish without an open window reached publication, err=%v calls=%d", err, calls.Load())
	}
	ready.Store(true)
	stale := begin
	stale.Binding.Revision++
	if status := post(stale, material.controller); status != http.StatusServiceUnavailable {
		t.Fatalf("requested a different active revision, got HTTP %d", status)
	}
	window, err := client.Begin(t.Context(), pin, bracket.scope)
	if err != nil || !window.NotBefore.Equal(bracket.notBefore) || !window.ExpiresAt.Equal(bracket.expiresAt) {
		t.Fatalf("begin = %+v, %v", window, err)
	}
	at := window.NotBefore
	stale.WindowID, stale.ObservedAt = window.ID, at.Format(routeledger.ObservationTimeLayout)
	if status := post(stale, material.controller); status != http.StatusServiceUnavailable || calls.Load() != 0 {
		t.Fatalf("mismatched finish reached publisher, HTTP %d and %d calls", status, calls.Load())
	}
	got, err := client.Finish(t.Context(), pin, bracket.scope, window.ID, at)
	if err != nil || got.SnapshotID != "native-snapshot" || !got.Selection.ObservedAt.Equal(at) ||
		!slices.Equal(got.Selection.InstanceIDs, bracket.instanceIDs) {
		t.Fatalf("finish = %+v, %v", got, err)
	}
	if _, err := client.Finish(t.Context(), pin, bracket.scope, window.ID, at); !errors.Is(err, ErrOrdinaryObservationUnavailable) || calls.Load() != 1 {
		t.Fatalf("window replay reached publication, err=%v calls=%d", err, calls.Load())
	}
}

func TestInstallationOrdinarySampleBoundsOpeningAndRedactsRejections(t *testing.T) {
	const budget = 10 * time.Second
	nativeScope, request := nativeSampleFixture()
	bracket := nativeBracketFixture(nativeScope, request)
	pin := OrdinarySamplePin{InstallationID: nativeScope.Route.InstallationID, Address: nativeScope.Route.Address,
		TargetID: nativeScope.EvidenceTargetID, ComponentID: nativeScope.ComponentID}
	failures := []struct {
		err    error
		reason string
	}{
		{errors.New("private upstream response"), "unavailable"},
		{context.DeadlineExceeded, "deadline"},
		{ErrOrdinaryNoReadyInstance, "no_ready"},
	}
	var calls atomic.Int32
	handler, err := NewInstallationOrdinarySampleHandler(pin.InstallationID, pin.TargetID, controller, budget,
		func(address store.Address) bool { return address == pin.Address },
		func(ctx context.Context, received OrdinarySamplePin, scope statusevidence.Scope) (*workloadobservation.SnapshotSampler, error) {
			index := calls.Add(1) - 1
			deadline, ok := ctx.Deadline()
			if remaining := time.Until(deadline); !ok || remaining <= 3*time.Second || remaining > budget {
				t.Errorf("installed opening budget remaining = %v, deadline present = %t", remaining, ok)
			}
			if received != pin || scope != bracket.scope {
				t.Error("opening reached the factory with a foreign pin")
			}
			if int(index) >= len(failures) {
				t.Error("unexpected factory call")
				return nil, routeledger.ErrUnavailable
			}
			return nil, failures[index].err
		}, ordinaryTestSnapshotWriter{})
	if err != nil {
		t.Fatal(err)
	}
	originalLogger := slog.Default()
	logs := make(ordinaryTestLog, 8)
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(originalLogger) })

	material := testCredentials(t)
	server := material.serve(t, material.observer, handler, 0)
	for _, failure := range failures {
		t.Run(failure.reason, func(t *testing.T) {
			client, err := NewOrdinarySampleClient(material.config(server, observerPeer, material.controller), pin)
			if err != nil {
				t.Fatal(err)
			}
			if window, err := client.Begin(t.Context(), pin, bracket.scope); window.ID != "" ||
				!errors.Is(err, ErrOrdinaryOpeningUnavailable) || strings.Contains(err.Error(), "private upstream response") {
				t.Fatalf("opening returned window %q, error %v", window.ID, err)
			}
			var line string
			select {
			case line = <-logs:
			default:
				t.Fatal("missing failure diagnostics")
			}
			if !strings.Contains(line, "phase=begin stage=binding reason="+failure.reason+" elapsed_ms=") ||
				strings.Contains(line, "private upstream response") || strings.Contains(line, pin.Address.ProjectID) {
				t.Fatalf("unexpected failure diagnostics %q", line)
			}
		})
	}
	if calls.Load() != 3 {
		t.Fatalf("factory called %d times", calls.Load())
	}
}

func TestOrdinaryOpeningProofLogsOnlyClassifiedDetails(t *testing.T) {
	nativeScope, request := nativeSampleFixture()
	bracket := nativeBracketFixture(nativeScope, request)
	pin := OrdinarySamplePin{InstallationID: nativeScope.Route.InstallationID, Address: nativeScope.Route.Address,
		TargetID: nativeScope.EvidenceTargetID, ComponentID: nativeScope.ComponentID}
	const private = "private upstream template contents"
	handler, err := newPinnedOrdinarySampleTestHandler(pin, controller, 0, func(ctx context.Context) (nativeSampleBracket, error) {
		workloadobservation.MarkOrdinaryProofStep(ctx, "kubernetes_pods_open")
		upstream := errors.Join(kubeobserve.ErrPodShapeMismatch, errors.New(private))
		workloadobservation.MarkOrdinaryProofFailure(ctx, upstream)
		return nativeSampleBracket{}, upstream
	})
	if err != nil {
		t.Fatal(err)
	}
	logs := make(ordinaryTestLog, 8)
	originalLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(originalLogger) })

	material := testCredentials(t)
	server := material.serve(t, material.observer, handler, 0)
	client, err := NewOrdinarySampleClient(material.config(server, observerPeer, material.controller), pin)
	if err != nil {
		t.Fatal(err)
	}
	if window, err := client.Begin(t.Context(), pin, bracket.scope); window.ID != "" ||
		!errors.Is(err, ErrOrdinaryOpeningUnavailable) || strings.Contains(err.Error(), private) ||
		strings.Contains(err.Error(), "kubernetes_pods_open") {
		t.Fatalf("opening returned window %q, error %v", window.ID, err)
	}
	select {
	case line := <-logs:
		for _, label := range []string{"phase=begin", "stage=opening_proof", "proof_step=kubernetes_pods_open", "proof_step_ms=", "proof_reason=shape_mismatch"} {
			if !strings.Contains(line, label) {
				t.Fatalf("missing %q in diagnostic %q", label, line)
			}
		}
		if strings.Contains(line, private) || strings.Contains(line, pin.Address.ProjectID) {
			t.Fatal("ordinary proof diagnostic contained private material")
		}
	default:
		t.Fatal("missing ordinary proof diagnostic")
	}
}

type ordinaryTestLog chan string

func (l ordinaryTestLog) Write(payload []byte) (int, error) {
	select {
	case l <- string(payload):
	default:
	}
	return len(payload), nil
}

type ordinaryTestSnapshotWriter struct{}

func (ordinaryTestSnapshotWriter) PutWorkloadSnapshot(context.Context, effectreadback.WorkloadSnapshot) error {
	return errors.New("unexpected snapshot write")
}

func TestOrdinarySampleClosingUsesRPCAndOriginalWindowDeadlines(t *testing.T) {
	const budget = 10 * time.Second
	nativeScope, request := nativeSampleFixture()
	pin := OrdinarySamplePin{InstallationID: nativeScope.Route.InstallationID, Address: nativeScope.Route.Address,
		TargetID: nativeScope.EvidenceTargetID, ComponentID: nativeScope.ComponentID}
	for _, tc := range []struct {
		name string
		age  time.Duration
	}{
		{name: "available RPC budget"},
		{name: "earlier original expiry", age: 9 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bracket := nativeBracketFixture(nativeScope, request)
			bracket.notBefore = bracket.notBefore.Add(-tc.age)
			bracket.expiresAt = bracket.expiresAt.Add(-tc.age)
			bracket.finish = func(ctx context.Context, at time.Time) (workloadobservation.SnapshotReceipt, error) {
				deadline, ok := ctx.Deadline()
				remaining := time.Until(deadline)
				if !ok || remaining <= 3*time.Second || remaining > budget || deadline.After(bracket.expiresAt) ||
					(tc.age != 0 && !deadline.Equal(bracket.expiresAt)) || (tc.age == 0 && !deadline.Before(bracket.expiresAt)) {
					t.Errorf("finish deadline=%v, remaining=%v, expiry=%v", deadline, remaining, bracket.expiresAt)
				}
				return nativeReceiptFixture(nativeScope, request, at), nil
			}
			handler, err := newPinnedOrdinarySampleTestHandler(pin, controller, budget, func(context.Context) (nativeSampleBracket, error) {
				return bracket, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			material := testCredentials(t)
			server := material.serve(t, material.observer, handler, 0)
			config := material.config(server, observerPeer, material.controller)
			config.Timeout = budget + time.Second
			client, err := NewOrdinarySampleClient(config, pin)
			if err != nil {
				t.Fatal(err)
			}
			window, err := client.Begin(t.Context(), pin, bracket.scope)
			if err != nil || !window.ExpiresAt.Equal(bracket.expiresAt) {
				t.Fatalf("opening did not preserve expiry, window=%+v err=%v", window, err)
			}
			if got, err := client.Finish(t.Context(), pin, bracket.scope, window.ID, window.NotBefore); err != nil || got.SnapshotID == "" {
				t.Fatalf("finish = %+v, %v", got, err)
			}
		})
	}
}

func TestOrdinarySampleClientDistinguishesDeadlineAndMalformedReply(t *testing.T) {
	nativeScope, request := nativeSampleFixture()
	bracket := nativeBracketFixture(nativeScope, request)
	pin := OrdinarySamplePin{InstallationID: nativeScope.Route.InstallationID, Address: nativeScope.Route.Address,
		TargetID: nativeScope.EvidenceTargetID, ComponentID: nativeScope.ComponentID}
	material := testCredentials(t)
	for _, tc := range []struct {
		stage   string
		handler http.HandlerFunc
	}{
		{"deadline", func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		}},
		{"invalid_response", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"response":"private upstream response"}`)
		}},
		{"observer_rejected", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "private upstream response", http.StatusForbidden)
		}},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			server := material.serve(t, material.observer, tc.handler, 0)
			config := material.config(server, observerPeer, material.controller)
			config.Timeout = time.Second
			client, err := NewOrdinarySampleClient(config, pin)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.Begin(t.Context(), pin, bracket.scope)
			if !errors.Is(err, ErrOrdinaryObservationUnavailable) || !strings.Contains(err.Error(), "stage="+tc.stage+" elapsed_ms=") ||
				strings.Contains(err.Error(), "private upstream response") {
				t.Fatalf("unexpected client diagnostics %v", err)
			}
		})
	}
}
