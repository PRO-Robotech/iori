// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/store"
)

func startInfrastructureAPI(t *testing.T, handler controlpull.Handler) *controlpull.Queue {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	socket := filepath.Join(t.TempDir(), "control", "out")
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
