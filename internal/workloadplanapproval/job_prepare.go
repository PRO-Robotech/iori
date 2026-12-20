// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplanapproval

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type JobDefinitionReader interface {
	ReadJobDefinition(context.Context, jobledger.Gate, jobledger.Key, string) (controllertarget.JobPlanQuery, error)
}

type JobPlanPublisher interface {
	PublishProtectedPlan(context.Context, controllertarget.JobPlanQuery, json.RawMessage) error
}

// JobMaterialPublisher publishes immutable public delivery material. The
// implementation calls authorize at native write admission for the exact Job.
type JobMaterialPublisher func(ctx context.Context, query controllertarget.JobPlanQuery, digest string,
	material DeliveryConfigMap, authorize func(context.Context) error) error

type JobPreparationConfig struct {
	// Migration binds a previously confirmed permit. Ordinary Jobs have no permit.
	Migration   *JobMigrationApproval
	Definitions JobDefinitionReader
	Material    *MaterialFactory
	Write       JobMaterialPublisher
	Policy      PolicyReader
	Plans       JobPlanPublisher
}

type JobPreparer struct{ config JobPreparationConfig }

func NewJobPreparer(config JobPreparationConfig) (*JobPreparer, error) {
	if config.Definitions == nil || config.Material == nil || config.Material.jobRenderer == nil ||
		config.Write == nil || config.Policy == nil || config.Plans == nil {
		return nil, jobledger.ErrInvalid
	}
	if config.Migration != nil {
		bound, err := config.Material.withJobMigration(*config.Migration)
		if err != nil {
			return nil, err
		}
		config.Material = bound
	}
	return &JobPreparer{config: config}, nil
}

// Prepare checks the accepted run and applied ACL before publishing material
// and the sealed Job plan. The plan owner independently verifies both the
// declaration and material before returning its durable acknowledgement.
func (p *JobPreparer) Prepare(ctx context.Context, expected controllertarget.JobPlanQuery) error {
	if p == nil || ctx == nil || ctx.Err() != nil || expected.Current == nil {
		return jobledger.ErrInvalid
	}
	selection := p.config.Material.config
	expires := jobFederationExpiry(expected.Federation, selection)
	if !time.Now().Before(expires) {
		return jobledger.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	confirm := func(ctx context.Context) error {
		current, err := p.config.Definitions.ReadJobDefinition(ctx, expected.Gate, expected.Key, expected.DefinitionDigest)
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return jobledger.ErrUnavailable
		}
		if current.Gate != expected.Gate || current.Key != expected.Key || current.DefinitionDigest != expected.DefinitionDigest ||
			!slices.Equal(current.ProtectedTargets, expected.ProtectedTargets) || !proto.Equal(current.Current, expected.Current) ||
			!time.Now().Before(jobFederationExpiry(current.Federation, selection)) {
			return jobledger.ErrStale
		}
		return p.config.Material.confirmJobMigration(ctx, current)
	}
	if err := confirm(ctx); err != nil {
		return err
	}
	plan, material, err := p.config.Material.PrepareJob(ctx, expected)
	if err != nil {
		return err
	}
	digest, err := p.config.Policy.ReadAppliedDigest(ctx, &plan)
	if err != nil {
		return err
	}
	if !workloaddelivery.ValidMaterialDigest(digest) || ctx.Err() != nil {
		return jobledger.ErrUnavailable
	}
	plan.ACLDigest = digest
	profile, err := effectreadback.EncodeProtectedJobProfile(expected.Key.InstallationID, plan)
	if err != nil {
		return jobledger.ErrInvalid
	}
	if err := confirm(ctx); err != nil {
		return err
	}
	if err := p.config.Write(ctx, expected, plan.DirectDelivery.MaterialDigest, material, confirm); err != nil {
		return err
	}
	matches, err := p.config.Material.Verify(ctx, &plan)
	if err != nil {
		return err
	}
	if !matches || ctx.Err() != nil {
		return jobledger.ErrUnavailable
	}
	if err := confirm(ctx); err != nil {
		return err
	}
	if err := p.config.Plans.PublishProtectedPlan(ctx, expected, profile); err != nil {
		return err
	}
	currentDigest, err := p.config.Policy.ReadAppliedDigest(ctx, &plan)
	if err != nil {
		return err
	}
	if currentDigest != digest || ctx.Err() != nil {
		return jobledger.ErrStale
	}
	return confirm(ctx)
}

func jobFederationExpiry(identity *ioriv1.LiveWorkloadIdentity, selection MaterialConfig) time.Time {
	expires := identity.GetExpiresAt()
	if identity == nil || len(identity.ProtoReflect().GetUnknown()) != 0 || identity.GetClusterId() != selection.Identity.ClusterID ||
		identity.GetAudience() != selection.VaultAudience || identity.GetClientId() != selection.ClientID ||
		"service_account:"+identity.GetServiceAccountId() != selection.SubjectID || expires == nil ||
		len(expires.ProtoReflect().GetUnknown()) != 0 || expires.CheckValid() != nil {
		return time.Time{}
	}
	return expires.AsTime()
}
