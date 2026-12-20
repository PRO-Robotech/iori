// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
)

type DatabaseMetricsReader interface {
	Read(context.Context, contract.Query, func(context.Context) (cnpgmetrics.Ownership, error)) (contract.Result, error)
}

func (s *Service) WithDatabaseMetrics(reader DatabaseMetricsReader) (*Service, error) {
	if s.databaseOrderStatus == nil || reader == nil {
		return nil, errors.New("database metrics require the database owner and private metrics reader")
	}
	enabled := *s
	enabled.databaseMetrics = reader
	return &enabled, nil
}

func (s *Service) DatabaseMetricsEnabled() bool { return s.databaseMetrics != nil }

func (s *Service) ReadDatabaseMetrics(ctx context.Context, environmentID, requestID string, window contract.PublicWindow) (contract.PublicResponse, error) {
	var empty contract.PublicResponse
	if !s.DatabaseMetricsEnabled() {
		return empty, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return empty, err
	}
	if !databaseidentity.ValidRequestID(requestID) {
		return empty, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/requestId", "FORMAT", "invalid database request ID")
	}
	query, ok := window.Query(time.Now())
	if !ok {
		return empty, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST",
			"choose up to 24 hours in the past 7 days, in Unix seconds", "fix_input", false)
	}
	// The source ID belongs to the database catalog. A summary-only reader
	// cannot enumerate order IDs through a metrics endpoint.
	address, err := s.authorizedReadEnvironment(ctx, caller, environmentID, readEnvironment)
	if err != nil {
		return empty, err
	}
	object := "iori_environment:" + environmentID
	if err := s.checkAccess(ctx, caller, object, readRevisionStatus, readEnvironment); err != nil {
		return empty, err
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return empty, err
	}

	basis, readErr := s.databaseStatusBasis(ctx, address, requestID)
	var result contract.Result
	var freshUntil time.Time
	if readErr == nil {
		if basis.AssignmentGeneration == 0 {
			readErr = apierror.Dependency()
		} else {
			result, freshUntil, readErr = s.readDatabaseMetricSeries(ctx, basis, query)
			current, err := s.databaseStatusBasis(ctx, address, requestID)
			if err != nil {
				readErr = err
			} else if current != basis {
				readErr = apierror.Dependency()
			}
		}
	}
	if err := s.recheckPlannedEnvironment(ctx, caller, address, readEnvironment, ""); err != nil {
		return empty, err
	}
	if err := s.checkAccess(ctx, caller, object, readRevisionStatus, readEnvironment); err != nil {
		return empty, err
	}
	if readErr != nil {
		return empty, readErr
	}
	if ctx.Err() != nil || !time.Now().Before(freshUntil) {
		return empty, apierror.Dependency()
	}
	return contract.PublicResponse{
		EnvironmentID: environmentID, RequestID: basis.RequestID, SourceID: basis.SourceID,
		Revision: basis.Revision, PublicWindow: window, Series: result.Series,
	}, nil
}

// The private reader brackets one bounded Victoria export with calls to
// observe. Verify the signed admission independently of the physical primary.
// An owner change or loss of authority invalidates the entire result.
func (s *Service) readDatabaseMetricSeries(ctx context.Context, basis DatabaseOrderStatusBasis, query contract.Query) (contract.Result, time.Time, error) {
	var empty contract.Result
	var opening, closing dborderstatus.Observation
	var observations int
	observe := func(ctx context.Context) (cnpgmetrics.Ownership, error) {
		observations++
		get, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		observation, err := dborderstatus.ReadCNPGMetrics(get, s.databaseOrderStatus.read, basis)
		now := time.Now()
		proof := observation.CNPGMetrics
		if err != nil || get.Err() != nil || proof == nil || !proof.Valid(now) ||
			proof.ObservedAt.After(observation.ObservedAt) || proof.FreshUntil.After(observation.FreshUntil) ||
			databaseObservedReason(observation, basis, now) != dborderstatus.PostgreSQLReady {
			return cnpgmetrics.Ownership{}, apierror.Dependency()
		}
		switch observations {
		case 1:
			opening = observation
		case 2:
			if observation.AdmissionDecisionID != opening.AdmissionDecisionID ||
				observation.AdmissionSpecDigest != opening.AdmissionSpecDigest ||
				observation.AdmissionRevision != opening.AdmissionRevision ||
				observation.AdmissionAssignmentGeneration != opening.AdmissionAssignmentGeneration ||
				observation.ObservedAt.Before(opening.ObservedAt) {
				return cnpgmetrics.Ownership{}, apierror.Dependency()
			}
			closing = observation
		default:
			return cnpgmetrics.Ownership{}, apierror.Dependency()
		}
		return *observation.CNPGMetrics, nil
	}
	result, err := s.databaseMetrics.Read(ctx, query, observe)
	if err != nil {
		if errors.Is(err, contract.ErrOwnership) || opening.CNPGMetrics == nil || observations >= 2 && closing.CNPGMetrics == nil {
			return empty, time.Time{}, apierror.Dependency()
		}
		return empty, time.Time{}, apierror.DependencyFor(apierror.SourceVictoriaMetrics, err)
	}
	if observations != 2 || closing.CNPGMetrics == nil || !result.Valid(query) {
		return empty, time.Time{}, apierror.Dependency()
	}
	return result, closing.CNPGMetrics.FreshUntil, nil
}
