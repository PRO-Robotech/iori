// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/corelib/backoff"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	cnpgMetricsPoll       = 10 * time.Second
	cnpgMetricsSweep      = time.Minute
	cnpgMetricsNextPage   = 2 * time.Second
	cnpgMetricsItemBudget = 5 * time.Second
)

func (w *loadedAssignmentInstallationWorkload) openCNPGTenantMetrics(ctx context.Context, registry *dborderbridge.InstallationRegistry) (
	*dbordereffect.CNPGTenantMetricsScrapes, func(context.Context), error,
) {
	cnpg := w.databaseNative.cnpg
	if !cnpg.file.TenantMetrics {
		return nil, nil, nil
	}
	if registry == nil || w.databaseOrderAudit == nil || w.databaseOrderAudit.itemReader == (assignmentDatabaseOrderItemReader{}) {
		return nil, nil, dborderowner.ErrInvalid
	}
	actor, _, err := w.assignmentDatabaseWriterActor(ctx)
	if err != nil {
		return nil, nil, err
	}
	kube := cnpg.file.Kubernetes
	roots, err := LoadRoots(kube.CAFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load CNPG tenant metrics Kubernetes trust: %w", err)
	}
	config := dbordereffect.CNPGTenantMetricsConfig{
		Origin: kube.Origin, CAFile: kube.CAFile, RootCAs: roots, ServerSPKI: cnpg.serverPin, Timeout: kube.Timeout.Value(),
		Credentials: func(ctx context.Context) (string, error) {
			current, token, err := w.assignmentDatabaseWriterActor(ctx)
			if err != nil || current.UID != actor.UID || current.CredentialID == "" {
				return "", dborderowner.ErrUnavailable
			}
			return token, nil
		},
	}
	scrapes, err := dbordereffect.NewCNPGTenantMetricsScrapes(config)
	if err != nil {
		return nil, nil, err
	}
	item := w.databaseOrderAudit.itemReader
	config.Credentials, err = item.credentials(dbordereffect.CNPGCreateClientConfig{
		Origin: kube.Origin, CAFile: kube.CAFile, RootCAs: roots, ServerSPKISHA256: cnpg.serverPin,
		Namespace: cnpg.namespace(dborderowner.Scope{InstallationID: registry.InstallationID}, registry.ClusterID),
		Writer:    dbordereffect.WriterIdentity{Username: actor.Username, UID: actor.UID},
	}, config.Timeout)
	if err != nil {
		return nil, nil, err
	}
	clusterGone, err := dbordereffect.NewCNPGTenantMetricsClusterAbsenceReader(config,
		dbordereffect.WriterIdentity{Username: item.Username, UID: item.UID},
		registry.InstallationID, registry.ClusterID, kube.NamespaceUID)
	if err != nil {
		return nil, nil, err
	}
	gc := cnpgTenantMetricsGC{scrapes: scrapes, registry: registry, namespaceUID: kube.NamespaceUID, clusterGone: clusterGone}
	return scrapes, gc.run, nil
}

type cnpgTenantMetricsGC struct {
	scrapes      *dbordereffect.CNPGTenantMetricsScrapes
	registry     *dborderbridge.InstallationRegistry
	namespaceUID string
	clusterGone  func(context.Context, dbordereffect.CNPGTenantMetricsTarget) (bool, error)
}

func (g cnpgTenantMetricsGC) run(ctx context.Context) {
	failures := backoff.ExponentialBackoffBuilder().WithInitialInterval(cnpgMetricsNextPage).
		WithMaxInterval(cnpgMetricsSweep).WithMaxElapsedThreshold(0).Build()
	var after string
	for ctx.Err() == nil {
		next, err := g.page(ctx, after)
		delay := cnpgMetricsSweep
		switch {
		case err == nil:
			failures.Reset()
			after = next
			if after != "" {
				delay = cnpgMetricsNextPage
			}
		case errors.Is(err, dborderowner.ErrConflict):
			// The continuation snapshot expired. Start a new sweep.
			after = ""
			delay = failures.NextBackOff()
		default:
			delay = failures.NextBackOff()
		}
		if !waitCNPGMetrics(ctx, delay) {
			return
		}
	}
}

func (g cnpgTenantMetricsGC) page(ctx context.Context, after string) (string, error) {
	page, next, err := g.scrapes.List(ctx, after)
	if err != nil {
		return "", err
	}
	for _, target := range page {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		namespace := target.Namespace
		if namespace.Scope.InstallationID != g.registry.InstallationID || namespace.ClusterID != g.registry.ClusterID ||
			namespace.NamespaceUID != g.namespaceUID {
			continue
		}
		check, cancel := context.WithTimeout(ctx, cnpgMetricsItemBudget)
		err := g.scrapes.Remove(check, target, func(ctx context.Context) (bool, error) {
			return g.retired(ctx, target)
		})
		cancel()
		if err != nil && ctx.Err() == nil {
			slog.Debug("CNPG metrics retirement pending")
		}
	}
	return next, nil
}

func (g cnpgTenantMetricsGC) retired(ctx context.Context, target dbordereffect.CNPGTenantMetricsTarget) (bool, error) {
	return cnpgMetricsRetired(ctx, target, g.registry.ReadTarget, g.clusterGone)
}

func cnpgMetricsRetired(ctx context.Context, target dbordereffect.CNPGTenantMetricsTarget,
	readTarget func(context.Context, dborderowner.Scope) (*ioriv1.ControllerTarget, error),
	clusterGone func(context.Context, dbordereffect.CNPGTenantMetricsTarget) (bool, error),
) (bool, error) {
	current, err := readTarget(ctx, target.Order.Key.Scope)
	if err == nil && current.GetCurrent() != nil && current.GetCurrent().GetSpec() != nil {
		for _, order := range current.GetCurrent().GetSpec().GetDatabaseRequests() {
			if order.GetId() == target.Order.Key.RequestID {
				return clusterGone(ctx, target)
			}
		}
		return true, nil
	}
	// Unavailable or denied Iori reads are not absence evidence. The
	// separate Kubernetes read can still prove that this Cluster is gone.
	return clusterGone(ctx, target)
}

// The scoped poll is the sole producer. Drop superseded hints, including
// after withdrawal, without making database reconciliation wait on metrics.
// Every write still requires independent live order and Cluster confirmation.
func publishCNPGMetricsCandidates(pending chan []dborderbridge.SourceOrder, orders []dborderbridge.SourceOrder) {
	if pending == nil {
		return
	}
	select {
	case <-pending:
	default:
	}
	if len(orders) > 0 {
		pending <- orders
	}
}

func runDatabaseTenantObservations(ctx context.Context, owner *dborderbridge.NativeOwner,
	scrapes *dbordereffect.CNPGTenantMetricsScrapes, registry observationregistry.Store, pending <-chan []dborderbridge.SourceOrder,
) {
	renewals := make(map[dborderowner.Key]time.Time)
	for {
		var orders []dborderbridge.SourceOrder
		select {
		case <-ctx.Done():
			return
		case orders = <-pending:
		}
		nextRenewals := make(map[dborderowner.Key]time.Time, len(orders))
		for _, order := range orders {
			if ctx.Err() != nil {
				return
			}
			nextRenewals[order.Key] = renewals[order.Key]
			logDue := registry != nil && !time.Now().Before(renewals[order.Key])
			if scrapes == nil && !logDue {
				continue
			}
			read, cancel := context.WithTimeout(ctx, cnpgMetricsItemBudget)
			desired, err := owner.ReadTenantObservations(read, order, scrapes != nil, logDue)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Debug("CNPG observation reconcile pending")
			}
			if desired.Metrics != nil {
				reconcile, done := context.WithTimeout(ctx, cnpgMetricsItemBudget)
				err := scrapes.Ensure(reconcile, desired.Metrics.Target, desired.Metrics.Confirm)
				done()
				if err != nil && ctx.Err() == nil {
					slog.Debug("CNPG metrics reconcile pending")
				}
			}
			if desired.Logs != nil {
				reconcile, done := context.WithTimeout(ctx, cnpgMetricsItemBudget)
				err := publishDatabaseLogBinding(reconcile, registry, order, *desired.Logs)
				done()
				if err == nil {
					nextRenewals[order.Key] = time.Now().Add(observationregistry.DatabaseLogRefreshInterval)
				} else if ctx.Err() == nil {
					slog.Debug("CNPG log routing pending")
				}
			}
		}
		renewals = nextRenewals
		if !waitCNPGMetrics(ctx, cnpgMetricsPoll) {
			return
		}
	}
}

func publishDatabaseLogBinding(ctx context.Context, registry observationregistry.Store, order dborderbridge.SourceOrder,
	desired dborderbridge.NativeTenantLogs,
) error {
	proof, err := desired.Observe(ctx)
	if err != nil {
		return err
	}
	// Vector uses milliseconds. Round the lower bound up and the upper
	// bound down to retain only the interval that was actually observed.
	since := proof.Since.UnixMilli()
	if time.UnixMilli(since).Before(proof.Since) {
		since++
	}
	binding := observationregistry.DatabaseLogBinding{
		InstallationID: order.Key.Scope.InstallationID, Address: kubeobserve.RouteReferenceAddress(order.Key.Scope.Address),
		RequestID: order.Key.RequestID, DecisionID: desired.DecisionID, ClusterID: proof.ClusterID, ClusterName: proof.ClusterName,
		ClusterUID: proof.ClusterUID, DatabaseUID: proof.DatabaseUID, PodName: proof.PodName, PodUID: proof.PodUID,
		Since: since, ObservedThrough: proof.ObservedAt.UnixMilli(),
	}
	return observationregistry.PublishDatabaseLogs(ctx, registry, binding, func(ctx context.Context) error {
		if err := desired.Confirm(ctx); err != nil {
			return err
		}
		if !proof.Valid(time.Now()) {
			return dborderowner.ErrUnavailable
		}
		return nil
	})
}

func waitCNPGMetrics(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
