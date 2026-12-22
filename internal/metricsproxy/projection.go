// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsproxy

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

// ProjectedScope is read independently in the Gateway and Proxy. The API has no
// role in choosing the owner, tenant, UID lifetime, or evidence revision.
type ProjectedScope struct {
	Trust    metricsgrant.Trust
	Registry *observationregistry.Projected
}

func (p ProjectedScope) Resolve(ctx context.Context, env string, q appmetrics.Query) (Scope, error) {
	if ctx == nil || ctx.Err() != nil || !p.Trust.Valid() || p.Registry == nil {
		return Scope{}, appmetrics.ErrUnavailable
	}
	now := time.Now()
	queryAt := now
	if issued, ok := metricsgrant.VerifiedQueryTime(ctx, env, q, now); ok {
		queryAt = issued
	}
	if !q.Valid(queryAt) {
		return Scope{}, appmetrics.ErrUnavailable
	}
	r, err := p.Registry.Read()
	if err != nil || ctx.Err() != nil {
		return Scope{}, appmetrics.ErrUnavailable
	}
	s, err := r.ResolveMetricsAt(p.Trust.InstallationID, p.Trust.ClusterID, env, q.Start, q.End, queryAt, time.Now())
	if err != nil || ctx.Err() != nil {
		return Scope{}, appmetrics.ErrUnavailable
	}
	scope := Scope{
		Target: metricsgrant.Target{AccountID: s.Address.AccountID, ProjectID: s.Address.ProjectID,
			ApplicationID: s.Address.ApplicationID, EnvironmentID: s.Address.EnvironmentID, Version: s.Version},
		Tenant: s.Tenant, ValidUntil: s.ValidUntil,
	}
	for _, v := range s.Windows {
		scope.Windows = append(scope.Windows, appmetrics.RouteWindow{Digest: v.Digest, Start: v.Start, End: v.End})
	}
	for _, v := range s.Covered {
		scope.Covered = append(scope.Covered, Interval{Start: v.Start, End: v.End})
	}
	return scope, nil
}

// Target is the only part of the resolution included in the signed operation.
func (p ProjectedScope) Target(ctx context.Context, env string, q appmetrics.Query) (metricsgrant.Target, time.Time, error) {
	s, err := p.Resolve(ctx, env, q)
	if err != nil || !s.Target.Valid() || !s.validWindow(q, time.Now()) {
		return metricsgrant.Target{}, time.Time{}, appmetrics.ErrUnavailable
	}
	return s.Target, s.ValidUntil, nil
}
