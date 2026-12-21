// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/store"
)

func startInfrastructureAPI(t *testing.T, handler controlpull.Handler) *controlpull.Queue {
	t.Helper()
	// The test name plus a private TMPDIR can exceed Linux's 107-byte
	// Unix socket path limit. Keep the private fixture name short.
	dir, err := os.MkdirTemp("", "iori-api-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ctx, cancel := context.WithCancel(t.Context())
	socket := filepath.Join(dir, "control", "out")
	queue, err := controlpull.Listen(ctx, socket)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- controlpull.Run(ctx, socket, 3, handler) }()
	t.Cleanup(func() {
		cancel()
		if err := queue.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
	return queue
}

func TestControllerPublishesOnlyTheAuthorizedTenantPerOperation(t *testing.T) {
	const uid = "b9f441c3-6020-495d-961c-3f89ce147850"
	a := store.Address{AccountID: "account-0001", ProjectID: "project-0001", ApplicationID: "app-0001"}
	want := observationregistry.Tenant{AccountID: 19, ProjectID: 432}
	var count atomic.Int32
	var deny atomic.Bool
	ctrl := infrastructureReconciler{registryUID: uid, tenant: func(_ context.Context, addr store.Address) (observationregistry.Tenant, bool, error) {
		count.Add(1)
		if deny.Load() || addr != a {
			return observationregistry.Tenant{}, false, observabilityhttp.ErrUnavailable
		}
		return want, true, nil
	}}
	tasks := startInfrastructureAPI(t, ctrl.reconcile)
	resolver := publishedVictoriaTenant(tasks, uid)
	got, ok, err := resolver(t.Context(), a)
	if err != nil || !ok || got != want {
		t.Fatalf("scoped projection: %+v, %t, %v", got, ok, err)
	}
	other := a
	other.ProjectID = "project-0002"
	if _, ok, err := resolver(t.Context(), other); err == nil || ok {
		t.Fatal("reused another project's tenant")
	}
	deny.Store(true)
	if _, ok, err := resolver(t.Context(), a); err == nil || ok {
		t.Fatal("authorized through stale registry")
	}
	if _, ok, err := publishedVictoriaTenant(tasks, "changed")(t.Context(), a); err == nil || ok || count.Load() != 3 {
		t.Fatal("unexpected registry lookup")
	}
}

func TestInfrastructureExchangeRejectsWrongScopeAndStaleController(t *testing.T) {
	var checks atomic.Int32
	queue := startInfrastructureAPI(t, func(_ context.Context, raw []byte, confirm controlpull.Confirm) ([]byte, error) {
		var task infrastructureRequest
		if !decodeDatabaseOwnerPacket(raw, &task) || task.Operation != controlPins || confirm != nil {
			return nil, dborderowner.ErrDenied
		}
		result := infrastructureResult{Operation: task.Operation, Serving: task.ServingPin, Reader: [32]byte{2}, Verifier: [32]byte{3}}
		switch checks.Add(1) {
		case 2:
			result.Serving[0]++
		case 3:
			result.Operation = controlGuard
		case 4:
			result.Reader = result.Verifier
		case 5:
			result.Verifier = [32]byte{}
		default:
		}
		return json.Marshal(result)
	})
	a := cnpgKindWriterFenceAuthority{lifetime: t.Context(), servingPin: [32]byte{1}, tasks: queue}
	if pin, err := a.guardReaderPin(t.Context()); err != nil || pin != ([32]byte{2}) {
		t.Fatalf("fresh pin: %x %v", pin, err)
	}
	for range 4 {
		if _, err := a.guardReaderPin(t.Context()); err == nil {
			t.Fatal("accepted a foreign or incomplete pin")
		}
	}
	if checks.Load() != 5 {
		t.Fatal("cached an earlier controller result")
	}
	if _, _, _, err := confirmDuringReconciliation(t.Context(), "iori-mvp", sha256.Sum256([]byte("binding"))); err == nil {
		t.Fatal("confirmed outside a pending operation")
	}
}

func TestFenceResponseMustUseTheSameSQLConfirmation(t *testing.T) {
	const id = "13651b25-4f9a-4735-bfd2-c5bd0e12e561"
	start := time.Now().UTC().Add(-time.Second)
	until := start.Add(2 * time.Minute)
	for _, change := range []string{"", "omit", "deny", "id", "start", "end", "mechanism", "earlier", "expired"} {
		t.Run(change, func(t *testing.T) {
			queue := startInfrastructureAPI(t, func(ctx context.Context, data []byte, confirm controlpull.Confirm) ([]byte, error) {
				if change != "omit" {
					_, _, _, _ = confirm(ctx, "iori-mvp", [32]byte{7})
				}
				interval := dbordereffect.CNPGWriterGuardFenceInterval{Mechanism: dbordereffect.CNPGWriterGuardOperationalFence, ID: id, ActiveSince: start, ValidUntil: until}
				when := start.Add(time.Second)
				switch change {
				case "id":
					interval.ID = "13651b25-4f9a-4735-bfd2-c5bd0e12e562"
				case "start":
					interval.ActiveSince = start.Add(time.Nanosecond)
				case "end":
					interval.ValidUntil = until.Add(-time.Nanosecond)
				case "mechanism":
					interval.Mechanism = "other"
				case "earlier":
					when = start.Add(-time.Nanosecond)
				case "expired":
					when = until
				}
				return json.Marshal(infrastructureResult{Operation: controlFence, Serving: [32]byte{1},
					Fence: &cnpgKindWriterFenceResponse{Version: 1, Observation: dbordereffect.CNPGWriterGuardFenceObservation{Interval: interval, ObservedAt: when}}})
			})
			a := cnpgKindWriterFenceAuthority{lifetime: t.Context(), servingPin: [32]byte{1}, tasks: queue,
				confirmInterval: func(_ context.Context, installation string, digest [32]byte) (string, time.Time, time.Time, error) {
					if change == "deny" || installation != "iori-mvp" || digest != ([32]byte{7}) {
						return "", time.Time{}, time.Time{}, dborderowner.ErrDenied
					}
					return id, start, until, nil
				}}
			out, err := a.reconcile(t.Context(), infrastructureRequest{Operation: controlFence})
			if (err == nil) != (change == "") || (err != nil && out.Fence != nil) {
				t.Fatalf("result accepted=%t, error=%v", out.Fence != nil, err)
			}
		})
	}
}

func TestControllerEpochRequiresCompleteCoverage(t *testing.T) {
	start := time.Now().Add(-time.Minute).UTC()
	e := cnpgKindWriterFenceEpoch{Version: 1, APIServer: cnpgAuditAPIServerFile{Origin: "https://kubernetes.default.svc", UID: "13651b25-4f9a-4735-bfd2-c5bd0e12e561", SPKISHA256: strings.Repeat("9", 64)},
		Namespace:           cnpgAuditNamespaceFile{InstallationID: "iori-mvp", ClusterID: "iori-kind", Name: "prt-cnpg", UID: "13651b25-4f9a-4735-bfd2-c5bd0e12e562"},
		ConfigurationSHA256: strings.Repeat("a", 64), CreateWebhookName: dbordereffect.CNPGKindWriterFenceWebhook,
		ProcessStart: start.Format(time.RFC3339Nano), CoveredFrom: start.Add(time.Second).Format(time.RFC3339Nano)}
	e.Node.Name, e.Node.UID = "iori-control-plane", "13651b25-4f9a-4735-bfd2-c5bd0e12e563"
	profile := cnpgKindWriterFenceProfile{APIServer: e.APIServer, ControlPlaneNode: e.Node.Name}
	if got, err := e.verifiedStart(profile); err != nil || !got.Equal(start) {
		t.Fatal(got, err)
	}
	for i, change := range []func(*cnpgKindWriterFenceEpoch){
		func(e *cnpgKindWriterFenceEpoch) { e.Version = 0 },
		func(e *cnpgKindWriterFenceEpoch) { e.Namespace = cnpgAuditNamespaceFile{} },
		func(e *cnpgKindWriterFenceEpoch) { e.Node.UID = "" },
		func(e *cnpgKindWriterFenceEpoch) { e.ProcessStart = "" },
		func(e *cnpgKindWriterFenceEpoch) { e.CoveredFrom = "" },
		func(e *cnpgKindWriterFenceEpoch) { e.CoveredFrom = start.Add(-time.Second).Format(time.RFC3339Nano) },
		func(e *cnpgKindWriterFenceEpoch) { e.ConfigurationSHA256 = "" },
		func(e *cnpgKindWriterFenceEpoch) { e.CreateWebhookName = "" },
	} {
		bad := e
		change(&bad)
		if _, err := bad.verifiedStart(profile); err == nil {
			t.Errorf("accepted incomplete epoch %d", i)
		}
	}
}
