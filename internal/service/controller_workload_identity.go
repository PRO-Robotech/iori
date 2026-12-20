// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func (s *Service) controllerWorkloadIdentity(ctx context.Context, state store.AssignmentState, mode string) (*ioriv1.LiveWorkloadIdentity, error) {
	enrollment := s.workloadEnrollment
	if enrollment == nil || mode != "active" || state.Current == nil || state.Latest == nil ||
		(state.Latest.InitialJobComponent == "" &&
			!slices.ContainsFunc(state.Latest.Targets, func(target store.FenceTarget) bool { return target.Kind == "workloads" })) {
		return nil, nil
	}
	address := applicationAddress(state.Address)
	config := enrollment.config
	current, err := enrollment.repo.ReadWorkloadEnrollment(ctx, address, config.ClusterID)
	if err != nil {
		return nil, storageError(err)
	}
	if ctx.Err() != nil {
		return nil, apierror.Dependency()
	}
	if current == nil {
		return nil, nil
	}
	if current.Address != address || current.ClusterID != config.ClusterID || current.Audience != config.Audience ||
		!ids.IsValid(current.ServiceAccountID, "sva") || !ids.IsValid(current.ClientID, "soc") ||
		!registrationversion.Valid(current.NativeSourceVersion) || !registrationversion.Valid(current.ExpiresAt) {
		return nil, apierror.Dependency()
	}
	if !time.Now().Before(current.ExpiresAt) {
		return nil, nil
	}
	return &ioriv1.LiveWorkloadIdentity{
		ClusterId: current.ClusterID, ServiceAccountId: current.ServiceAccountID, ClientId: current.ClientID,
		Audience: current.Audience, ExpiresAt: timestamppb.New(current.ExpiresAt),
	}, nil
}
