// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package metricsproxy

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

func TestProjectedScopeFailsClosedWhenEvidenceCannotBeRead(t *testing.T) {
	f := newProxyFixture(t)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for name, tc := range map[string]struct {
		ctx        context.Context
		projection ProjectedScope
	}{
		"missing registry":      {ctx: t.Context(), projection: ProjectedScope{Trust: f.trust}},
		"unconfigured registry": {ctx: t.Context(), projection: ProjectedScope{Trust: f.trust, Registry: &observationregistry.Projected{}}},
		"unconfigured trust":    {ctx: t.Context(), projection: ProjectedScope{Registry: observationregistry.NewProjected()}},
		"canceled":              {ctx: canceled, projection: ProjectedScope{Trust: f.trust, Registry: observationregistry.NewProjected()}},
		"nil context":           {projection: ProjectedScope{Trust: f.trust, Registry: observationregistry.NewProjected()}},
	} {
		t.Run(name, func(t *testing.T) {
			env, query := f.claims.Target.EnvironmentID, f.claims.Query
			if got, err := tc.projection.Resolve(tc.ctx, env, query); err != appmetrics.ErrUnavailable ||
				got.Target != (metricsgrant.Target{}) || len(got.Windows) != 0 || len(got.Covered) != 0 || !got.ValidUntil.IsZero() {
				t.Fatalf("unverified resolution: %+v, %v", got, err)
			}
			if got, validUntil, err := tc.projection.Target(tc.ctx, env, query); err != appmetrics.ErrUnavailable ||
				got != (metricsgrant.Target{}) || !validUntil.Equal(time.Time{}) {
				t.Fatalf("unverified target: %+v, %v, %v", got, validUntil, err)
			}
		})
	}
}
