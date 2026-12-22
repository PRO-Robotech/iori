// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const (
	managedHTTPSMetricsSyncInterval = 15 * time.Second
	managedHTTPSMetricsRetireBudget = 3 * time.Second
)

func (r *assignmentManagedHTTPSRuntime) openObservationRegistry(reader kubeobserve.RouteReferenceReaderConfig, config *assignmentObservationRegistry) error {
	if config == nil {
		return nil
	}
	primaryUID := kubeobserve.UID(config.ConfigMapUID)
	var err error
	r.registry, err = kubeobserve.NewObservationRegistryClient(reader, primaryUID)
	if err != nil || config.ReleaseName == "" {
		return err
	}
	r.metricsRegistry, err = kubeobserve.NewMetricsRegistryClient(reader, config.ReleaseName)
	if err != nil {
		return err
	}
	r.metricsMirror, err = observationregistry.NewMetricsMirror(r.registry, r.metricsRegistry, primaryUID)
	return err
}

func (r *assignmentManagedHTTPSRuntime) withMetricsMirror(run AssignmentControllerPoll, interval time.Duration) AssignmentControllerPoll {
	if r == nil || r.metricsMirror == nil {
		return run
	}
	return func(ctx context.Context, emit func(assignmentcontroller.Event), observe func(error)) error {
		mirrorCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.runMetricsMirror(mirrorCtx, interval)
		}()
		defer func() {
			cancel()
			<-done
		}()
		return run(ctx, emit, observe)
	}
}

func (r *assignmentManagedHTTPSRuntime) runMetricsMirror(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var cursor, lastFailure string
	for ctx.Err() == nil {
		var err error
		if r.observer != nil {
			profile := r.authority.profile
			sweep, cancel := context.WithTimeout(ctx, managedHTTPSMetricsRetireBudget)
			cursor, err = retireMissingManagedHTTPSMetrics(sweep, r.registry, profile.InstallationID, profile.ClusterID,
				cursor, time.Now(), r.observer.HTTPRouteAbsent)
			cancel()
		}
		if err = errors.Join(err, r.metricsMirror.Sync(ctx)); err == nil {
			lastFailure = ""
		} else if ctx.Err() == nil && err.Error() != lastFailure {
			slog.WarnContext(ctx, "managed HTTPS metrics registry reconciliation deferred", "error", err)
			lastFailure = err.Error()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func retireMissingManagedHTTPSMetrics(ctx context.Context, store observationregistry.Store, installationID, clusterID, after string,
	now time.Time, check func(context.Context, kubeobserve.RouteReferenceObject) (bool, error),
) (string, error) {
	record, err := store.Read(ctx)
	if err != nil {
		return after, err
	}
	snapshot, err := observationregistry.Decode([]byte(record.JSON))
	if err != nil {
		return after, err
	}
	routes, err := snapshot.ExpiredMetricsRoutes(installationID, clusterID, after, now)
	if err != nil || len(routes) == 0 {
		return "", err
	}
	var failure error
	for _, binding := range routes {
		if err := ctx.Err(); err != nil {
			return after, errors.Join(failure, err)
		}
		after = binding.Digest
		missing, err := check(ctx, binding.HTTPRoute)
		if err == nil && missing {
			err = observationregistry.RevokeMetrics(ctx, store, binding, func(ctx context.Context) error {
				missing, err := check(ctx, binding.HTTPRoute)
				if err == nil && !missing {
					return observationregistry.ErrStale
				}
				return err
			})
		}
		if failure == nil && err != nil && !errors.Is(err, observationregistry.ErrStale) {
			failure = err
		}
	}
	return after, failure
}

func (w *loadedAssignmentInstallationWorkload) publishManagedHTTPSObservation(ctx context.Context, workload assignmentcontroller.ManagedHTTPSWorkload,
	observation kubeobserve.ManagedHTTPSObservation, checkCurrent assignmentcontroller.ManagedHTTPSCurrentCheck,
) error {
	runtime := w.managedHTTPS()
	if ctx == nil || runtime == nil || runtime.registry == nil || checkCurrent == nil || observation.AccessLogBinding == nil {
		return kubeobserve.ErrManagedHTTPSPending
	}
	binding := *observation.AccessLogBinding
	// Verify exactly the binding submitted to the registry on every attempt.
	observation.AccessLogBinding = &binding
	basis := workload.Traffic
	profile := runtime.authority.profile
	if binding.InstallationID != workload.Scope.InstallationID || binding.InstallationID != profile.InstallationID ||
		binding.ClusterID != basis.ClusterID || binding.ClusterID != profile.ClusterID ||
		binding.ComponentID != workload.ComponentID || binding.Address != kubeobserve.RouteReferenceAddress(workload.Scope.Address) ||
		binding.Revision != workload.Revision || binding.Revision != basis.Revision ||
		binding.NamespaceUID != basis.NamespaceUID || binding.DeploymentUID != basis.DeploymentUID {
		return workloadfence.ErrStale
	}
	confirm := func(ctx context.Context) error {
		return runtime.authority.checkCurrent(ctx, workload.Scope, workload.ComponentID, workload.Revision, checkCurrent,
			func(ctx context.Context, selected managedHTTPSSelection) error {
				if err := basis.ValidateFor(selected.plan); err != nil {
					return err
				}
				return runtime.observer.VerifyAccessLogBinding(ctx, selected.plan, observation)
			})
	}
	publish := observationregistry.Publish
	if runtime.metricsMirror != nil {
		publish = observationregistry.PublishMetrics
	}
	if err := publish(ctx, runtime.registry, binding, confirm); err != nil {
		return fmt.Errorf("publish managed HTTPS observation: %w", err)
	}
	return nil
}
