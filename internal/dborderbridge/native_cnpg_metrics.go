// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	cnpgkube "github.com/PRO-Robotech/iori/internal/cnpgmetrics/kube"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// NativeTenantMetrics carries the desired scrape and the checks required at
// its physical write boundary. It is local to the active database owner.
type NativeTenantMetrics struct {
	Target  dbordereffect.CNPGTenantMetricsTarget
	Confirm func(context.Context) error
}

type NativeTenantLogs struct {
	DecisionID string
	Observe    func(context.Context) (contract.Ownership, error)
	Confirm    func(context.Context) error
}

type NativeTenantObservations struct {
	Metrics *NativeTenantMetrics
	Logs    *NativeTenantLogs
}

type nativeTenantObservationSource struct {
	target       orderTarget
	clusterID    string
	namespaceUID string
	readStatus   func(context.Context, dborderowner.Key) (dborderowner.ProviderOrderStatus, error)
	resolvePlan  func(context.Context, dborderowner.EffectOrder) (dbordereffect.CNPGOrderPlan, dborderowner.EffectPlan, string, error)
	readCluster  dbordereffect.ReadCNPGCreateItem
	readLogs     func(context.Context, cnpgkube.Target) (contract.Ownership, error)
}

// ReadTenantObservations shares one WAL-backed, frozen order read for the two
// independent observation outputs. It cannot admit or execute a database order.
func (o *NativeOwner) ReadTenantObservations(ctx context.Context, candidate SourceOrder, metrics, logs bool) (NativeTenantObservations, error) {
	if o == nil || o.tenantObservations == nil {
		return NativeTenantObservations{}, nil
	}
	return o.tenantObservations.read(ctx, candidate, metrics, logs)
}

func (s *nativeTenantObservationSource) read(ctx context.Context, candidate SourceOrder, metrics, logs bool) (NativeTenantObservations, error) {
	var result NativeTenantObservations
	if ctx == nil || ctx.Err() != nil || candidate.Key.Scope != s.target.scope {
		return result, dborderowner.ErrDenied
	}
	snapshot, err := s.readStatus(ctx, candidate.Key)
	if errors.Is(err, dborderowner.ErrNotFound) {
		return result, nil
	}
	if err != nil || ctx.Err() != nil {
		return result, safeError(err)
	}
	order := snapshot.Order
	if order.Publication == nil || snapshot.Stopped {
		return result, nil
	}
	if snapshot.WAL.Generation == 0 || !matchesAccepted(candidate, order.Accepted) || order.Resources == nil ||
		!matchesScopedResources(s.clusterID, s.namespaceUID, *order.Resources) ||
		order.Publication.Key != order.Accepted.Key || order.Publication.AttemptID != order.Accepted.AttemptID ||
		order.Publication.PublishedAt.Before(order.Accepted.AcceptedAt) || *order.Resources != order.Publication.Resources {
		return result, dborderowner.ErrConflict
	}
	effect := dborderowner.EffectOrder{Key: order.Accepted.Key, AttemptID: order.Accepted.AttemptID, DecisionID: order.Accepted.DecisionID}
	plan, _, digest, err := s.resolvePlan(ctx, effect)
	if err != nil || ctx.Err() != nil {
		return result, safeError(err)
	}
	if snapshot.FrozenPlan.FrozenAt.IsZero() || snapshot.FrozenPlan.Plan.Order != effect || snapshot.FrozenPlan.Digest != digest {
		return result, dborderowner.ErrConflict
	}
	confirm := func(ctx context.Context) error {
		closing, err := s.readStatus(ctx, candidate.Key)
		if err != nil || ctx.Err() != nil {
			return safeError(err)
		}
		if !sameNativeOrderStatus(snapshot, closing) {
			return dborderowner.ErrConflict
		}
		current, err := s.target.readOrderSource(ctx, candidate.Key.RequestID)
		if err != nil {
			return err
		}
		if current != candidate || ctx.Err() != nil {
			return dborderowner.ErrConflict
		}
		return nil
	}
	var metricsErr, logsErr error
	if metrics {
		target, verify, err := dbordereffect.CNPGTenantMetricsForPlan(plan, *order.Resources, effect, s.readCluster)
		metricsErr = err
		if err == nil && verify != nil {
			result.Metrics = &NativeTenantMetrics{Target: target, Confirm: func(ctx context.Context) error {
				if err := verify(ctx); err != nil {
					return err
				}
				return confirm(ctx)
			}}
		}
	}
	if logs && s.readLogs != nil {
		target, err := cnpgkube.TargetFromPublication(*order.Publication, effect.DecisionID)
		if err != nil || target.ClusterName != plan.MaterialTarget.ClusterName || target.DatabaseName != plan.MaterialTarget.DatabaseName {
			logsErr = dborderowner.ErrDenied
		} else {
			result.Logs = &NativeTenantLogs{DecisionID: effect.DecisionID, Confirm: confirm, Observe: func(ctx context.Context) (contract.Ownership, error) {
				proof, err := s.readLogs(ctx, target)
				if err != nil || !target.Matches(proof) || !proof.Valid(time.Now()) {
					return contract.Ownership{}, dborderowner.ErrUnavailable
				}
				return proof, nil
			}}
		}
	}
	return result, errors.Join(metricsErr, logsErr)
}
