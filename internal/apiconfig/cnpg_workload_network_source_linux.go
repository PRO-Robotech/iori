//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// A receipt is a discovery hint. The current assignment, fence, approved
// plan, applied ACL and all database bindings are independently re-read.
type cnpgNetworkCandidate struct {
	address   store.Address
	admission *workloadplans.DeploymentPodAdmission
}

type cnpgNetworkSource struct {
	observation *nativeWorkloadObservation
	network     *cnpgNetworkDirectory
}

func (s cnpgNetworkSource) page(ctx context.Context, after store.Address) ([]cnpgNetworkCandidate, error) {
	o := s.observation
	records, err := o.plans.ListAdmittedDeploymentCandidates(ctx, o.installation, o.cluster, o.config.TargetID,
		s.network.directory.component, o.profile.ID, after)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	candidates := make([]cnpgNetworkCandidate, 0, len(records))
	for i := range records {
		candidates = append(candidates, cnpgNetworkCandidate{address: records[i].Selection.Scope.Address, admission: &records[i]})
	}
	return candidates, nil
}

func (s cnpgNetworkSource) desired(ctx context.Context, candidate cnpgNetworkCandidate) ([]cnpgNetworkIntent, error) {
	o := s.observation
	address, record := candidate.address, candidate.admission
	var err error
	if record == nil {
		record, err = o.plans.FindAdmittedDeploymentCandidate(ctx, o.installation, o.cluster, o.config.TargetID,
			s.network.directory.component, o.profile.ID, address)
	}
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if record == nil {
		return nil, nil
	}
	read, err := s.deployment(address, record)
	if err != nil {
		return nil, err
	}
	var intents []cnpgNetworkIntent
	err = read.ObserveActiveLaunch(ctx, read.key, s.network.directory.component, o.profile.ID,
		func(ctx context.Context, _ *ioriv1.ControllerTarget, plan *effectreadback.WorkloadPlan) error {
			var err error
			intents, err = s.fromPlan(ctx, read, plan)
			return err
		})
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return intents, nil
}

func (s cnpgNetworkSource) deployment(address store.Address, record *workloadplans.DeploymentPodAdmission) (*nativeDeploymentRead, error) {
	o := s.observation
	if record == nil || record.Selection.Scope.Address != address || record.Selection.ComponentID != s.network.directory.component {
		return nil, dborderowner.ErrDenied
	}
	witness, err := launchadmission.VerifyDeploymentPodWitness(record.Data, o.publicKey)
	if err != nil || !o.matchesWitness(record, witness, record.PodUID) {
		return nil, dborderowner.ErrDenied
	}
	return o.bind(record.Selection, witness)
}

// The network controller handles only public authorization metadata. It
// never opens a database DSN, receives a Vault token, or selects a Pod by
// an identifier supplied in a delivery request.
func (s cnpgNetworkSource) fromPlan(ctx context.Context, read *nativeDeploymentRead, plan *effectreadback.WorkloadPlan) ([]cnpgNetworkIntent, error) {
	if plan == nil || plan.Scope != read.selection.Scope || plan.DirectDelivery == nil {
		return nil, dborderowner.ErrDenied
	}
	hasDSN := false
	for _, file := range plan.Render {
		if file.Key == "dsn" && file.DatabaseBindingDigest != "" {
			hasDSN = true
			break
		}
	}
	if !hasDSN {
		return nil, nil
	}
	w := read.witness
	m := s.network
	slots, err := databaseGuardSlots(plan, m.directory.mount)
	if err != nil {
		return nil, err
	}
	scope := cnpgNetworkScope(s.observation.installation, s.observation.endpoint.Namespace, plan)
	if !scope.Valid() || scope.LaunchPlanDigest != w.Candidate.Query.LaunchPlanDigest ||
		scope.NamespaceUID != w.NamespaceUID || scope.ServiceAccountUID != w.ServiceAccountUID {
		return nil, dborderowner.ErrDenied
	}
	if _, err := read.projection.ReadAppliedRevision(ctx, plan); err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	guard := databaseGuard{primary: m.directory.primary, mount: m.directory.mount, observe: m.observe}
	facts, until, err := guard.bindings(ctx, scope, w.KanameServiceAccountID, w.KanameClientID, slots)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	// The delivery guard chooses the first occurrence per document.
	seen := make(map[workloaddelivery.Reference]bool)
	var intents []cnpgNetworkIntent
	for index, slot := range slots {
		if slot.selector.Key != "dsn" || seen[slot.ref] {
			continue
		}
		seen[slot.ref] = true
		target, err := m.target(ctx, scope, facts[index])
		if err != nil {
			return nil, err
		}
		intent, err := cnpgIntentForTarget(scope, w.KanameServiceAccountID, w.KanameClientID, slots, slot.selector.Slot, target)
		if err != nil {
			return nil, err
		}
		intents = append(intents, intent)
	}
	if ctx.Err() != nil || !time.Now().Before(until) {
		return nil, dborderowner.ErrUnavailable
	}
	return intents, nil
}

func cnpgNetworkScope(installation, vaultNamespace string, plan *effectreadback.WorkloadPlan) workloaddelivery.Scope {
	address := plan.Scope.Address
	return workloaddelivery.Scope{
		InstallationID: installation, ClusterID: plan.ClusterID, AccountID: address.AccountID, ProjectID: address.ProjectID,
		ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ComponentID: plan.ComponentID,
		NamespaceUID: plan.NamespaceUID, ServiceAccountUID: plan.ServiceAccountUID, ProfileID: plan.ProfileID,
		ProfileDigest: plan.ProfileDigest, LaunchPlanDigest: plan.LaunchPlanDigest, VaultNamespace: vaultNamespace,
		AssignmentGeneration: strconv.FormatInt(plan.Scope.AssignmentGeneration, 10), Revision: strconv.FormatInt(plan.Scope.SpecRevision, 10),
	}
}
