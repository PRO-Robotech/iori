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
	"github.com/PRO-Robotech/iori/internal/store"
)

type ApplicationMetricsReader interface {
	Read(context.Context, store.Address, appmetrics.Query) ([]appmetrics.Sample, error)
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
	if !query.Valid(time.Now()) {
		return appmetrics.Series{}, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST",
			"invalid application metrics signal or time range", "fix_input", false)
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, environmentID, readRevisionStatus)
	if err != nil {
		return appmetrics.Series{}, err
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return appmetrics.Series{}, err
	}

	samples, readErr := s.applicationMetrics.Read(ctx, address, query)
	if err := s.recheckPlannedEnvironment(ctx, caller, address, readRevisionStatus, readEnvironment); err != nil {
		return appmetrics.Series{}, err
	}
	if readErr != nil {
		return appmetrics.Series{}, apierror.DependencyFor(apierror.SourceVictoriaMetrics, readErr)
	}
	if samples == nil {
		samples = []appmetrics.Sample{}
	}
	return appmetrics.Series{Query: query, Samples: samples}, nil
}
