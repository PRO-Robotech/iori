// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"golang.org/x/sync/errgroup"
)

const (
	kindWALGenesisMount     = "/var/run/iori/wal-genesis"
	kindWALControllerConfig = kindWALGenesisMount + "/config.json"
	walControllerInterval   = 30 * time.Second
)

// RunWithAssignmentWALController supervises the long-running WAL controller and
// starts its dependent service only after the first confirmed reconciliation.
// A lost response never triggers a blind retry of a write.
func RunWithAssignmentWALController(ctx context.Context, serve func(context.Context) error) error {
	config, err := readGenesisJSON[genesisConfig](kindWALControllerConfig)
	if err != nil || serve == nil || config.LocalWorkload || !config.AssignmentController || config.TemplateIdentity == "" {
		return errors.New("invalid Kind WAL controller configuration")
	}
	return runKindWALController(ctx, config, true, func(live context.Context, pinned genesisIntake) error {
		// The assignment loop itself needs WAL. Start its observation worker
		// after enrollment, before opening any dependent services.
		return config.runWALObservations(live, pinned, serve)
	})
}

func runKindWALController(ctx context.Context, config genesisConfig, clients bool, serve func(context.Context, genesisIntake) error) error {
	var pinned genesisIntake
	var published bool
	reconcile := func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, genesisDeadline)
		defer cancel()
		if !published {
			if _, err := config.publish(ctx, &pinned); err != nil && !(clients && errors.Is(err, kubeobserve.ErrKindWALWithdrawn)) {
				return err
			}
			published = true
		}
		if clients {
			// This path reads the same installation and published placement
			// again before comparing the exact installed client selectors.
			return reconcileKindDatabaseClients(ctx, pinned)
		}
		admission, err := config.kubernetesAdmission(pinned)
		if err != nil {
			return err
		}
		current, err := config.openIntake(ctx, admission, false)
		if err != nil || current != pinned {
			return errors.New("original WAL installation no longer confirmed")
		}
		_, err = config.verifyPublished(ctx, admission, pinned, pinned.closedAdmission())
		return err
	}
	return runWALController(ctx, reconcile, func(live context.Context) error {
		return serve(live, pinned)
	})
}

func runWALController(ctx context.Context, reconcile, serve func(context.Context) error) error {
	// A controller may start while the operator is still provisioning CNPG.
	// Re-observe with bounded backoff instead of restarting the Pod to poll.
	for delay := time.Second; ; delay = min(delay*2, 10*time.Second) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := reconcile(ctx); err == nil {
			break
		} else {
			slog.WarnContext(ctx, "waiting for Kind WAL reconciliation", "error", err, "retry", delay)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	// Terminate dependent listeners on loss of a confirmed installation and
	// never re-bootstrap a replacement Cluster in this controller lifetime.
	group, groupCtx := errgroup.WithContext(ctx)
	runCtx, cancel := context.WithCancel(groupCtx)
	defer cancel()
	group.Go(func() error {
		defer cancel()
		return serve(runCtx)
	})
	group.Go(func() error {
		ticker := time.NewTicker(walControllerInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return nil
			case <-ticker.C:
				if err := reconcile(runCtx); err != nil && runCtx.Err() == nil {
					return fmt.Errorf("Kind WAL controller lost confirmed installation: %w", err)
				}
			}
		}
	})
	return group.Wait()
}
