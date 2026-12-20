// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

const (
	baoAuditPeriod    = 30 * time.Second
	baoAuditTimeout   = 20 * time.Second
	baoAuditFreshness = 2 * baoAuditPeriod
)

// A failed check immediately invalidates readiness. A hung reconciler also
// loses readiness, even if its most recent completed check succeeded.
type foundationHealth struct {
	lastSuccess atomic.Pointer[time.Time]
}

func (h *foundationHealth) available(now time.Time) bool {
	last := h.lastSuccess.Load()
	return last != nil && !now.Before(*last) && now.Sub(*last) < baoAuditFreshness
}

func (h *foundationHealth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet || r.URL.Path != "/readyz" || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !h.available(time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *foundationHealth) audit(ctx context.Context, check func(context.Context) error) error {
	attempt, cancel := context.WithTimeout(ctx, baoAuditTimeout)
	defer cancel()
	err := check(attempt)
	if err == nil {
		err = attempt.Err()
	}
	if err != nil {
		h.lastSuccess.Store(nil)
		return err
	}
	now := time.Now()
	h.lastSuccess.Store(&now)
	return nil
}

func runBaoController(ctx context.Context, origin string, log io.Writer) error {
	reconcileDatabase, err := kindidentity.LoadBaoDatabasePlatformController()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", ":8080")
	if err != nil {
		return errors.New("OpenBao platform readiness listener unavailable")
	}
	defer listener.Close()
	var health foundationHealth
	server := &http.Server{
		Handler: &health, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second,
		WriteTimeout: 3 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10,
	}
	defer server.Close()
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(listener) }()
	timer := time.NewTimer(0)
	defer timer.Stop()
	var databaseStatus <-chan string
	if reconcileDatabase != nil {
		workCtx, stop := context.WithCancel(ctx)
		updates := make(chan string)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runBaoDatabaseController(workCtx, &health, reconcileDatabase, updates)
		}()
		defer func() {
			stop()
			<-done
		}()
		databaseStatus = updates
	}
	fenceStatus, stopFence := startBaoCNPGWriterFence(ctx, origin)
	defer stopFence()
	stageStatus, stopStage := startBaoCNPGMigrationStage(ctx)
	defer stopStage()
	var status string
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-stopped:
			return errors.New("OpenBao platform readiness server stopped")
		case update := <-databaseStatus:
			fmt.Fprintln(log, update)
		case err := <-fenceStatus:
			if err != nil && ctx.Err() == nil {
				fmt.Fprintln(log, "CNPG writer fence unavailable:", err)
			}
		case err, active := <-stageStatus:
			if !active {
				stageStatus = nil
			} else if err != nil && ctx.Err() == nil {
				fmt.Fprintln(log, "CNPG migration stage unavailable:", err)
			}
		case <-timer.C:
			interval := baoAuditPeriod
			result := "OpenBao foundation verified"
			if err := health.audit(ctx, func(attempt context.Context) error {
				if err := kindidentity.ReconcileBaoFoundation(attempt); err != nil {
					return err
				}
				return kindidentity.ReconcileConsumerCAs(attempt, origin)
			}); err != nil {
				if ctx.Err() != nil {
					return nil
				}
				result = "OpenBao foundation unavailable: " + err.Error()
				interval = 5 * time.Second
			}
			if result != status {
				fmt.Fprintln(log, result)
				status = result
			}
			timer.Reset(interval)
		}
	}
}

func runBaoDatabaseController(ctx context.Context, health *foundationHealth, reconcile func(context.Context) error, updates chan<- string) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	var status string
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			timer.Reset(5 * time.Second)
			if !health.available(time.Now()) {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, baoAuditTimeout)
			err := reconcile(attempt)
			cancel()
			result := "OpenBao database controller available"
			if err != nil {
				result = "OpenBao database controller: " + err.Error()
			}
			if result == status {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case updates <- result:
				status = result
			}
		}
	}
}
