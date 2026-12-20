// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

// NativeTenantMetrics carries the desired scrape and the checks required at
// its physical write boundary. It is local to the active database owner.
type NativeTenantMetrics struct {
	Target  dbordereffect.CNPGTenantMetricsTarget
	Confirm func(context.Context) error
}

type nativeTenantMetricsSource struct {
	target      orderTarget
	readStatus  func(context.Context, dborderowner.Key) (dborderowner.ProviderOrderStatus, error)
	resolvePlan func(context.Context, dborderowner.EffectOrder) (dbordereffect.CNPGOrderPlan, dborderowner.EffectPlan, string, error)
	readCluster dbordereffect.ReadCNPGCreateItem
}

// ReadTenantMetrics reads the already accepted order. Monitoring never admits
// a request or executes a database effect.
func (o *NativeOwner) ReadTenantMetrics(ctx context.Context, candidate SourceOrder) (*NativeTenantMetrics, error) {
	if o == nil || o.tenantMetrics == nil {
		return nil, nil
	}
	return o.tenantMetrics.read(ctx, candidate)
}

func (s *nativeTenantMetricsSource) read(ctx context.Context, candidate SourceOrder) (*NativeTenantMetrics, error) {
	if ctx == nil || ctx.Err() != nil || candidate.Key.Scope != s.target.scope {
		return nil, dborderowner.ErrDenied
	}
	snapshot, err := s.readStatus(ctx, candidate.Key)
	if errors.Is(err, dborderowner.ErrNotFound) {
		return nil, nil
	}
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
	}
	order := snapshot.Order
	if order.Publication == nil || snapshot.Stopped {
		return nil, nil
	}
	if !matchesAccepted(candidate, order.Accepted) || order.Resources == nil ||
		order.Publication.Key != order.Accepted.Key || order.Publication.AttemptID != order.Accepted.AttemptID ||
		order.Publication.PublishedAt.IsZero() || *order.Resources != order.Publication.Resources {
		return nil, dborderowner.ErrConflict
	}
	effect := dborderowner.EffectOrder{Key: order.Accepted.Key, AttemptID: order.Accepted.AttemptID, DecisionID: order.Accepted.DecisionID}
	plan, _, digest, err := s.resolvePlan(ctx, effect)
	if err != nil || ctx.Err() != nil {
		return nil, safeError(err)
	}
	if snapshot.FrozenPlan.FrozenAt.IsZero() || snapshot.FrozenPlan.Plan.Order != effect || snapshot.FrozenPlan.Digest != digest {
		return nil, dborderowner.ErrConflict
	}
	target, verifyCluster, err := dbordereffect.CNPGTenantMetricsForPlan(plan, *order.Resources, effect, s.readCluster)
	if err != nil || verifyCluster == nil {
		return nil, err
	}
	return &NativeTenantMetrics{Target: target, Confirm: func(ctx context.Context) error {
		if err := verifyCluster(ctx); err != nil {
			return err
		}
		closing, err := s.readStatus(ctx, candidate.Key)
		if err != nil || ctx.Err() != nil {
			return safeError(err)
		}
		if closing.WAL != snapshot.WAL || closing.Stopped || closing.Order.Accepted != order.Accepted ||
			closing.Order.Resources == nil || *closing.Order.Resources != *order.Resources ||
			closing.Order.Publication == nil || closing.Order.Publication.EvidenceDigest != order.Publication.EvidenceDigest ||
			closing.FrozenPlan.Digest != snapshot.FrozenPlan.Digest {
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
	}}, nil
}
