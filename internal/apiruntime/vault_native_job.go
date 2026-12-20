// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type vaultJobAssignmentReader interface {
	ReadInstallationJobTarget(context.Context, service.VaultWorkloadInstallation, store.Address) (*ioriv1.ControllerTarget, error)
}

func (r nativeWorkloadProjection) readJobTarget(ctx context.Context, address store.Address) (*ioriv1.ControllerTarget, error) {
	reader, ok := r.assignments.(vaultJobAssignmentReader)
	if !ok || ctx == nil || ctx.Err() != nil || r.config.JobTargetID == "" {
		return nil, vaultkv.ErrUnavailable
	}
	pin := r.config.Installation
	pin.TargetID = r.config.JobTargetID
	first, err := reader.ReadInstallationJobTarget(ctx, pin, address)
	if err != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if first == nil {
		return nil, nil
	}
	identity := first.GetLiveWorkloadIdentity()
	expires := identity.GetExpiresAt()
	if identity.GetClusterId() != r.cluster || identity.GetAudience() != r.audience || expires == nil || expires.CheckValid() != nil ||
		!time.Now().Before(expires.AsTime()) {
		return nil, vaultkv.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, expires.AsTime())
	defer cancel()
	allowed, err := r.subjects.CheckSubject(ctx, "service_account:"+pin.ControllerSubjectID,
		"iori_environment:"+address.EnvironmentID, "v_readcontrollertarget")
	if err != nil || ctx.Err() != nil {
		return nil, vaultkv.ErrUnavailable
	}
	if !allowed {
		return nil, nil
	}
	current, err := reader.ReadInstallationJobTarget(ctx, pin, address)
	if err != nil || ctx.Err() != nil || !proto.Equal(current, first) {
		return nil, vaultkv.ErrUnavailable
	}
	return current, nil
}
