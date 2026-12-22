// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/appmetrics"
	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/store"
)

type ApplicationMetricsReader interface {
	Read(context.Context, store.Address, appmetrics.Query) ([]appmetrics.Sample, error)
}

// ApplicationMetricsCoveredReader returns a series with verified bucket coverage.
type ApplicationMetricsCoveredReader interface {
	ReadCovered(context.Context, store.Address, appmetrics.Query) (appmetrics.Series, error)
}

func (s *Service) WithApplicationMetrics(reader ApplicationMetricsReader) (*Service, error) {
	if reader == nil {
		return nil, errors.New("application metrics requires its private reader")
	}
	enabled := *s
	enabled.applicationMetrics = reader
	return &enabled, nil
}

func (s *Service) ApplicationMetricsEnabled() bool { return s.applicationMetrics != nil }

// ReadApplicationMetrics admits a status reader to aggregate signals for one registered environment.
func (s *Service) ReadApplicationMetrics(ctx context.Context, environmentID string, query appmetrics.Query) (appmetrics.Series, error) {
	if !s.ApplicationMetricsEnabled() {
		return appmetrics.Series{}, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return appmetrics.Series{}, err
	}
	visibilityOnly := metricsgrant.VisibilityOnly(ctx)
	if !visibilityOnly && !query.Valid(metricsgrant.RelayedQueryTime(ctx, environmentID, query, time.Now())) {
		return appmetrics.Series{}, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST",
			"invalid application metrics signal or time range", "fix_input", false)
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, environmentID, readRevisionStatus)
	if err != nil {
		return appmetrics.Series{}, err
	}
	if visibilityOnly {
		// The Gateway sent this request only to resolve Iori's visibility status.
		return appmetrics.Series{}, apierror.Forbidden()
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return appmetrics.Series{}, err
	}

	series := appmetrics.Series{Query: query}
	var readErr error
	if covered, ok := s.applicationMetrics.(ApplicationMetricsCoveredReader); ok {
		series, readErr = covered.ReadCovered(ctx, address, query)
		if readErr == nil && (series.Query != query || !series.ValidCoverage()) {
			readErr = appmetrics.ErrUnavailable
		}
	} else {
		series.Samples, readErr = s.applicationMetrics.Read(ctx, address, query)
	}
	if err := s.recheckPlannedEnvironment(ctx, caller, address, readRevisionStatus, readEnvironment); err != nil {
		return appmetrics.Series{}, err
	}
	if readErr != nil {
		return appmetrics.Series{}, apierror.DependencyFor(apierror.SourceVictoriaMetrics, readErr)
	}
	if series.Samples == nil {
		series.Samples = []appmetrics.Sample{}
	}
	return series, nil
}
