// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
)

// RequestQuota spends one unit for an authorized subject and canonical scope.
// Private Project discovery uses the authenticated controller's Account bucket.
// Zero means admitted. A positive delay means exhausted, and an
// error means the decision cannot be confirmed.
type RequestQuota func(ctx context.Context, subject string, address store.Address, mutation bool) (time.Duration, error)

func (s *Service) WithRequestQuota(quota RequestQuota) (*Service, error) {
	if quota == nil {
		return nil, errors.New("request quota requires an installed shared authority")
	}
	configured := *s
	configured.requestQuota = quota
	return &configured, nil
}

func (s *Service) chargeRequest(ctx context.Context, caller attempt, address store.Address, mutation bool) error {
	if s.requestQuota == nil {
		return nil
	}
	principal, id, _ := strings.Cut(caller.actor.SubjectID, ":")
	accountDiscovery := !mutation && address.ProjectID == "" && principal == "service_account" &&
		caller.surface == privateControllerAudience && caller.actor.AccountID == address.AccountID
	if (principal != "user" && principal != "service_account") || !kanameIDPattern.MatchString(id) ||
		!kanameIDPattern.MatchString(address.AccountID) || (!accountDiscovery && !kanameIDPattern.MatchString(address.ProjectID)) {
		return apierror.Dependency()
	}
	delay, err := s.requestQuota(ctx, caller.actor.SubjectID,
		store.Address{AccountID: address.AccountID, ProjectID: address.ProjectID}, mutation)
	if err != nil {
		return postgresDependency(err)
	}
	if ctx.Err() != nil || delay < 0 {
		return apierror.Dependency()
	}
	if delay > 0 {
		return apierror.RateLimited(delay)
	}
	return nil
}

func (s *Service) admitPrivateReport(ctx context.Context, caller attempt, address store.Address, relation string) error {
	object := "iori_environment:" + address.EnvironmentID
	if err := s.checkAccess(ctx, caller, object, relation, ""); err != nil || s.requestQuota == nil {
		return err
	}
	if err := s.chargeRequest(ctx, caller, address, true); err != nil {
		return err
	}
	// Keep a fresh check adjacent to the replay lookup, which can bind an
	// alias after the separate quota transaction has finished.
	return s.checkAccess(ctx, caller, object, relation, "")
}
