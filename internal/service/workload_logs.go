// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type WorkloadLogsReader interface {
	ReadWorkload(context.Context, store.Address, ingresslogs.WorkloadSource, string, ingresslogs.Query) ([]ingresslogs.WorkloadEvent, error)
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
	if source == ingresslogs.DatabaseLogs {
		if err := s.requireOrderedDatabase(ctx, address, database); err != nil {
			if checkErr := s.recheckPlannedEnvironment(ctx, caller, address, action, readEnvironment); checkErr != nil {
				return page, checkErr
			}
			return page, err
		}
	}
	events, readErr := s.workloadLogs.ReadWorkload(ctx, address, source, database, query)
	if err := s.recheckPlannedEnvironment(ctx, caller, address, action, readEnvironment); err != nil {
		return page, err
	}
	if readErr != nil {
		return page, apierror.DependencyFor(apierror.SourceVictoriaLogs, readErr)
	}
	if events == nil {
		events = []ingresslogs.WorkloadEvent{}
	}
	return ingresslogs.WorkloadPage{Query: query, Events: events}, nil
}

func (s *Service) requireOrderedDatabase(ctx context.Context, address store.Address, database string) error {
	environment, current, err := s.repo.ReadEnvironment(ctx, address)
	if err != nil {
		return storageError(err)
	}
	if !environment.Confirmed || environment.Address != address || current == nil || current.NormalizationVersion < spec.Version4 {
		return apierror.NotFound()
	}
	var declaration ioriv1.ApplicationSpec
	if protojson.Unmarshal(current.Spec, &declaration) != nil || declaration.GetSchemaVersion() != "2" {
		return apierror.Dependency()
	}
	if !slices.ContainsFunc(declaration.GetDatabaseRequests(), func(order *ioriv1.DatabaseRequest) bool {
		return order.GetId() == database
	}) {
		return apierror.NotFound()
	}
	return nil
}
