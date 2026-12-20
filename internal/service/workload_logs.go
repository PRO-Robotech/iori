// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/store"
)

type WorkloadLogsReader interface {
	ReadWorkload(context.Context, store.Address, ingresslogs.WorkloadSource, string, ingresslogs.Query) ([]ingresslogs.WorkloadEvent, error)
}

type databaseLogsReader interface {
	ReadDatabase(context.Context, store.Address, string, contract.Ownership, ingresslogs.Query) ([]ingresslogs.WorkloadEvent, error)
}

func (s *Service) WithWorkloadLogs(reader WorkloadLogsReader) (*Service, error) {
	if reader == nil {
		return nil, errors.New("workload logs requires its private reader")
	}
	enabled := *s
	enabled.workloadLogs = reader
	return &enabled, nil
}

func (s *Service) WorkloadLogsEnabled() bool { return s.workloadLogs != nil }

func (s *Service) ReadWorkloadLogs(ctx context.Context, environmentID string, source ingresslogs.WorkloadSource,
	database string, query ingresslogs.Query,
) (ingresslogs.WorkloadPage, error) {
	page := ingresslogs.WorkloadPage{}
	if !s.WorkloadLogsEnabled() {
		return page, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return page, err
	}
	if !query.Valid(time.Now()) || !source.ValidDatabase(database) {
		return page, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "invalid log window, limit or database", "fix_input", false)
	}
	var action string
	switch source {
	case ingresslogs.BuildLogs:
		action = "v_readbuildlogs"
	case ingresslogs.ApplicationLogs:
		action = "v_readapplicationlogs"
	case ingresslogs.DatabaseLogs:
		action = "v_readdatabaselogs"
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, environmentID, action)
	if err != nil {
		return page, err
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return page, err
	}
	var events []ingresslogs.WorkloadEvent
	var until time.Time
	var readErr error
	if source == ingresslogs.DatabaseLogs {
		events, until, readErr = s.readDatabaseLogs(ctx, address, database, query)
	} else {
		events, readErr = s.workloadLogs.ReadWorkload(ctx, address, source, database, query)
		if readErr != nil {
			readErr = apierror.DependencyFor(apierror.SourceVictoriaLogs, readErr)
		}
	}
	if err := s.recheckPlannedEnvironment(ctx, caller, address, action, readEnvironment); err != nil {
		return page, err
	}
	if readErr != nil {
		return page, readErr
	}
	if source == ingresslogs.DatabaseLogs && (ctx.Err() != nil || !time.Now().Before(until)) {
		return page, apierror.Dependency()
	}
	if events == nil {
		events = []ingresslogs.WorkloadEvent{}
	}
	return ingresslogs.WorkloadPage{Query: query, Events: events}, nil
}

func (s *Service) readDatabaseLogs(ctx context.Context, address store.Address, database string, query ingresslogs.Query) (
	[]ingresslogs.WorkloadEvent, time.Time, error,
) {
	basis, err := s.databaseStatusBasis(ctx, address, database)
	if err != nil {
		return nil, time.Time{}, err
	}
	reader, ok := s.workloadLogs.(databaseLogsReader)
	if !ok || s.databaseOrderStatus == nil || basis.AssignmentGeneration <= 0 {
		return nil, time.Time{}, apierror.Dependency()
	}
	observe := func(ctx context.Context) (dborderstatus.Observation, error) {
		bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		observation, err := dborderstatus.ReadCNPGLogs(bounded, s.databaseOrderStatus.read, basis)
		now := time.Now()
		if err != nil || bounded.Err() != nil || observation.CNPGLogs == nil || !observation.CNPGLogs.Valid(now) ||
			observation.CNPGLogs.ObservedAt.After(observation.ObservedAt) || observation.CNPGLogs.FreshUntil.After(observation.FreshUntil) ||
			databaseObservedReason(observation, basis, now) != dborderstatus.PostgreSQLReady {
			return dborderstatus.Observation{}, apierror.Dependency()
		}
		return observation, nil
	}
	first, err := observe(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	before := *first.CNPGLogs
	bounded, cancel := context.WithDeadline(ctx, before.FreshUntil)
	defer cancel()
	events, err := reader.ReadDatabase(bounded, address, database, before, query)
	if err != nil {
		return nil, time.Time{}, apierror.DependencyFor(apierror.SourceVictoriaLogs, err)
	}
	last, err := observe(bounded)
	if err != nil {
		return nil, time.Time{}, err
	}
	if first.AdmissionDecisionID != last.AdmissionDecisionID || first.AdmissionRevision != last.AdmissionRevision ||
		first.AdmissionSpecDigest != last.AdmissionSpecDigest || first.AdmissionAssignmentGeneration != last.AdmissionAssignmentGeneration ||
		!last.CNPGLogs.ObservedAt.After(before.ObservedAt) || !before.SameLifetime(*last.CNPGLogs) {
		return nil, time.Time{}, apierror.Dependency()
	}
	current, err := s.databaseStatusBasis(bounded, address, database)
	if err != nil {
		return nil, time.Time{}, err
	}
	if current != basis || bounded.Err() != nil {
		return nil, time.Time{}, apierror.Dependency()
	}
	until := before.FreshUntil
	if last.CNPGLogs.FreshUntil.Before(until) {
		until = last.CNPGLogs.FreshUntil
	}
	return events, until, nil
}
