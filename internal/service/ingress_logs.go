// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/store"
)

const readIngressLogs = "v_readingresslogs"

type IngressLogsReader interface {
	Read(context.Context, store.Address, ingresslogs.Query) ([]ingresslogs.Event, error)
}

func (s *Service) WithIngressLogs(reader IngressLogsReader) (*Service, error) {
	if reader == nil {
		return nil, errors.New("ingress logs requires its private reader")
	}
	enabled := *s
	enabled.ingressLogs = reader
	return &enabled, nil
}

func (s *Service) IngressLogsEnabled() bool { return s.ingressLogs != nil }

func (s *Service) ReadIngressLogs(ctx context.Context, environmentID string, query ingresslogs.Query) (ingresslogs.Page, error) {
	if !s.IngressLogsEnabled() {
		return ingresslogs.Page{}, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return ingresslogs.Page{}, err
	}
	if !query.Valid(time.Now()) {
		return ingresslogs.Page{}, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST",
			"invalid ingress log time window or limit", "fix_input", false)
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, environmentID, readIngressLogs)
	if err != nil {
		return ingresslogs.Page{}, err
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return ingresslogs.Page{}, err
	}
	events, readErr := s.ingressLogs.Read(ctx, address, query)
	if err := s.recheckPlannedEnvironment(ctx, caller, address, readIngressLogs, readEnvironment); err != nil {
		return ingresslogs.Page{}, err
	}
	if readErr != nil {
		return ingresslogs.Page{}, apierror.DependencyFor(apierror.SourceVictoriaLogs, readErr)
	}
	if events == nil {
		events = []ingresslogs.Event{}
	}
	return ingresslogs.Page{Query: query, Events: events}, nil
}
