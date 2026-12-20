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
	"sync"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

const (
	baoBootstrapTimeout = 5 * time.Minute
	baoRetryPeriod      = 5 * time.Second
	baoAuditPeriod      = 30 * time.Second
	baoAuditTimeout     = 20 * time.Second
	baoAuditFreshness   = 2 * baoAuditPeriod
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
	reconcileKubelet, err := kindidentity.LoadKindKubeletController(origin)
	if err != nil {
		return err
	}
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
	// The cold PKI and auth setup must not inherit the much shorter audit
	// deadline. Direct Kubernetes Auth requires the resulting serving CA.
	if err := awaitBaoBootstrap(ctx, stopped, log, func(attempt context.Context) error {
		return kindidentity.ReconcileOpenBaoBootstrap(attempt, origin)
	}); err != nil || ctx.Err() != nil {
		return err
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	// Consumer releases are installed later. Their retries must not block
	// foundation readiness, each other or the database admission handlers.
	workCtx, stop := context.WithCancel(ctx)
	updates := make(chan string)
	var workers sync.WaitGroup
	defer func() {
		stop()
		workers.Wait()
	}()
	start := func(name string, interval, timeout time.Duration, reconcile func(context.Context) error) {
		workers.Go(func() {
			runBaoConsumerController(workCtx, &health, name, interval, timeout, reconcile, updates)
		})
	}
	if reconcileKubelet != nil {
		start("Kind kubelet serving certificate", baoAuditPeriod, baoAuditTimeout, reconcileKubelet)
	}
	if reconcileDatabase != nil {
		start("OpenBao database controller", 5*time.Second, baoAuditTimeout, reconcileDatabase)
	}
	start("Consumer certificates", baoAuditPeriod, baoAuditTimeout, func(ctx context.Context) error {
		return kindidentity.ReconcileBaoCertificatePublications(ctx, origin)
	})
	start("Platform application keys", baoAuditPeriod, baoAuditTimeout, func(ctx context.Context) error {
		return kindidentity.ReconcileOpenBaoPlatformKeys(ctx, origin)
	})
	start("Kaname federation", baoAuditPeriod, baoAuditTimeout, func(ctx context.Context) error {
		return kindidentity.ReconcileKanameFederation(ctx, origin)
	})
	start("Kaname model", baoAuditPeriod, baoAuditTimeout, func(ctx context.Context) error {
		return kindidentity.ReconcileKanameModel(ctx, origin)
	})
	// First enrollment can make three sequential Kaname calls. It has its
	// own deadline and must not delay any other reconciliation loop.
	start("Gateway OAuth clients", baoAuditPeriod, 4*time.Minute, func(ctx context.Context) error {
		return apiconfig.ReconcileGatewayOAuth(ctx, origin)
	})
	start("OpenBao authorization", baoAuditPeriod, baoAuditTimeout, func(ctx context.Context) error {
		return kindidentity.ReconcileOpenBaoAuthorization(ctx, origin)
	})
	stageStatus, stopStage := startBaoCNPGMigrationStage(ctx)
	defer stopStage()
	var status string
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-stopped:
			return errors.New("OpenBao platform readiness server stopped")
		case update := <-updates:
			fmt.Fprintln(log, update)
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
				if err := kindidentity.ReconcileConsumerCAs(attempt, origin); err != nil {
					return err
				}
				if err := kindidentity.ReconcileOpenBaoServing(attempt, origin); err != nil {
					return err
				}
				return kindidentity.ReconcileNativeJobSigningPublication(attempt, origin)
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

func awaitBaoBootstrap(ctx context.Context, stopped <-chan error, log io.Writer, reconcile func(context.Context) error) error {
	timer := time.NewTimer(0)
	defer timer.Stop()
	var status string
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-stopped:
			return errors.New("OpenBao platform readiness server stopped during initialization")
		case <-timer.C:
			attempt, cancel := context.WithTimeout(ctx, baoBootstrapTimeout)
			err := reconcile(attempt)
			if err == nil {
				err = attempt.Err()
			}
			cancel()
			if err == nil || ctx.Err() != nil {
				return nil
			}
			if err.Error() != status {
				status = err.Error()
				fmt.Fprintln(log, "OpenBao initialization pending:", status)
			}
			timer.Reset(baoRetryPeriod)
		}
	}
}

func runBaoConsumerController(ctx context.Context, health *foundationHealth, name string, interval, timeout time.Duration,
	reconcile func(context.Context) error, updates chan<- string,
) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	var status string
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if !health.available(time.Now()) {
				timer.Reset(5 * time.Second)
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, timeout)
			err := reconcile(attempt)
			cancel()
			result := name + " available"
			if err != nil {
				result = name + ": " + err.Error()
				timer.Reset(5 * time.Second)
			} else {
				timer.Reset(interval)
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
