// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"maps"
	"slices"
	"strconv"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func (r *Renderer) databaseNetworkTemplate(plan *effectreadback.WorkloadPlan,
	entries []effectreadback.WorkloadRenderBinding,
) (podTemplateConfig, error) {
	cfg := r.podTemplateConfig()
	if !r.config.DatabaseNetworkAccess || plan.DirectDelivery == nil || plan.DirectDelivery.FederationTokenAudience == "" ||
		!slices.ContainsFunc(entries, func(entry effectreadback.WorkloadRenderBinding) bool { return entry.DatabaseBindingDigest != "" }) {
		return cfg, nil
	}
	address := plan.Scope.Address
	scope := workloaddelivery.Scope{InstallationID: r.config.Key.InstallationID, ClusterID: plan.ClusterID,
		AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID,
		EnvironmentID: address.EnvironmentID, ComponentID: plan.ComponentID, NamespaceUID: plan.NamespaceUID,
		ServiceAccountUID: plan.ServiceAccountUID, ProfileID: plan.ProfileID, ProfileDigest: plan.ProfileDigest,
		LaunchPlanDigest: plan.LaunchPlanDigest, AssignmentGeneration: strconv.FormatInt(plan.Scope.AssignmentGeneration, 10),
		Revision: strconv.FormatInt(plan.Scope.SpecRevision, 10)}
	label, err := scope.DatabaseNetworkLabelValue()
	if err != nil {
		return podTemplateConfig{}, denied("database network policy requires a sealed workload identity")
	}
	cfg.labels = maps.Clone(cfg.labels)
	cfg.labels[workloaddelivery.DatabaseNetworkLabel] = label
	return cfg, nil
}
