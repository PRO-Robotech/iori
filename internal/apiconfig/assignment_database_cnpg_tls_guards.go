// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func (c *AssignmentDatabaseCNPG) confirmTenantTLSGuards(ctx context.Context, ns dbordereffect.NamespaceTarget) error {
	if c == nil || ctx == nil || ctx.Err() != nil || c.file.Kubernetes.NamespaceUID != ns.NamespaceUID ||
		c.file.Kubernetes.Namespace != ns.Namespace || c.file.Kubernetes.ClusterID != ns.ClusterID ||
		c.qualificationActor().Username != dbordereffect.CNPGQualificationActorUsername {
		return dborderowner.ErrDenied
	}
	reader, err := c.qualificationReader(ns)
	if err != nil {
		return err
	}
	return reader.ConfirmTenantTLSGuards(ctx)
}
