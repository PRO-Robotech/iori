// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type CurrentJobDefinitionReader interface {
	ReadCurrentJobDefinition(context.Context, string) (controllertarget.JobPlanQuery, error)
}

type managedJobACL struct {
	definitions          CurrentJobDefinitionReader
	identity             WorkloadIdentityReader
	query                kubeobserve.ProfileIdentityQuery
	renderer             *deploymentrender.JobRenderer
	subjectTokenAudience string
}

// NewManagedJobACLSlot supplies exact config and secret rules from an accepted
// Job declaration before its protected launch plan is published. It contributes
// to the existing complete per-application inventory.
func NewManagedJobACLSlot(config Config, pin WorkloadSlotConfig, bindings RuntimeBindingAuthority,
	definitions CurrentJobDefinitionReader, identity WorkloadIdentityReader, render deploymentrender.JobRendererConfig,
	audience string, database DatabaseBindingAuthority,
) (*WorkloadSlot, error) {
	slot := newWorkloadSlot(config, pin, bindings, database)
	scope := jobledger.Scope{InstallationID: config.InstallationID, OwnerID: pin.OwnerID, TargetID: pin.TargetID, Address: pin.Address}
	if slot == nil || definitions == nil || identity == nil || config.InstallationID != "iori-mvp" ||
		pin.OwnerID != "native-jobs" || pin.TargetID != "native-jobs" || pin.ClusterID != "iori-kind" ||
		render.Scope != scope || render.ControllerID != pin.ControllerID || render.ComponentID != pin.ComponentID ||
		render.ClusterID != pin.ClusterID || render.NamespaceUID != pin.NamespaceUID || render.ServiceAccountUID != pin.ServiceAccountUID ||
		!workloaddelivery.ValidFederatedAudiences(audience, pin.FederationAudience, pin.VaultAudience) {
		return nil, ErrProjectionUnavailable
	}
	renderer, err := deploymentrender.NewJobRenderer(render)
	if err != nil {
		return nil, ErrProjectionUnavailable
	}
	slot.jobACL = &managedJobACL{definitions: definitions, identity: identity, renderer: renderer, subjectTokenAudience: audience,
		query: kubeobserve.ProfileIdentityQuery{ClusterID: pin.ClusterID, AccountID: pin.Address.AccountID, ApplicationID: pin.Address.ApplicationID,
			NamespaceUID: kubeobserve.UID(pin.NamespaceUID), ServiceAccountUID: kubeobserve.UID(pin.ServiceAccountUID)}}
	return slot, nil
}

func (s *WorkloadSlot) managedJob(ctx context.Context) (*workloadCurrent, error) {
	pin, deps := s.pin, s.jobACL
	first, err := deps.definitions.ReadCurrentJobDefinition(ctx, pin.ComponentID)
	if errors.Is(err, jobledger.ErrDenied) && ctx.Err() == nil {
		return nil, nil
	}
	if err != nil || !s.matchesManagedJob(first) {
		return nil, ErrProjectionUnavailable
	}
	first.Current = proto.CloneOf(first.Current)
	first.Federation = proto.CloneOf(first.Federation)
	ctx, cancel := context.WithDeadline(ctx, first.Federation.GetExpiresAt().AsTime())
	defer cancel()
	if err := deps.identity.Check(ctx, deps.query); err != nil {
		return nil, managedACLIdentityError(ctx, err)
	}
	selection := statusevidence.Scope{Address: pin.Address, AssignmentGeneration: first.Gate.Pair.Generation,
		SpecRevision: first.Gate.Pair.Revision, ProtectedTargetsDigest: first.Gate.Pair.TargetsDigest}
	target := &ioriv1.ControllerTarget{Current: first.Current}
	logical, rendered, err := deploymentrender.ResolveNativeBindings(pin.Address, pin.ComponentID, s.config.Endpoint, nil,
		target, nil, s.deliveryScope(selection, ""))
	if err != nil {
		return nil, ErrProjectionUnavailable
	}
	digest, err := deps.renderer.DeriveNativeLaunchPlan(ctx, first, deploymentrender.NativeLaunchInputs{
		Bindings: logical, Render: rendered, SubjectTokenAudience: deps.subjectTokenAudience,
		FederationTokenAudience: pin.FederationAudience, VaultAudience: pin.VaultAudience})
	if err != nil {
		return nil, ErrProjectionUnavailable
	}
	current := &workloadCurrent{scope: s.deliveryScope(selection, digest), placement: selection, target: first.ProtectedTargets[0]}
	if !current.scope.Valid() || !readWorkloadRules(current, pin.Address, s.config, logical, rendered) || len(current.database) != 0 {
		return nil, ErrProjectionUnavailable
	}
	allowed, err := s.authorizeManagedBindings(ctx, current)
	if err != nil {
		return nil, ErrProjectionUnavailable
	}
	if err := deps.identity.Check(ctx, deps.query); err != nil {
		return nil, managedACLIdentityError(ctx, err)
	}
	latest, err := deps.definitions.ReadCurrentJobDefinition(ctx, pin.ComponentID)
	if err != nil || ctx.Err() != nil || !s.matchesManagedJob(latest) || latest.Gate != first.Gate || latest.Key != first.Key ||
		latest.DefinitionDigest != first.DefinitionDigest || !proto.Equal(latest.Federation, first.Federation) ||
		!proto.Equal(latest.Current, first.Current) {
		return nil, ErrProjectionUnavailable
	}
	if !allowed {
		return nil, nil
	}
	return current, nil
}

func (s *WorkloadSlot) matchesManagedJob(q controllertarget.JobPlanQuery) bool {
	pin := s.pin
	target := store.FenceTarget{Kind: "jobs", TargetID: pin.TargetID}
	expiry := q.Federation.GetExpiresAt()
	return q.Gate.Open && q.Gate.Scope == (jobledger.Scope{InstallationID: s.key.InstallationID, OwnerID: pin.OwnerID,
		TargetID: pin.TargetID, Address: pin.Address}) && q.Gate.ControllerID == pin.ControllerID && q.Gate.Pair.Generation == 1 &&
		q.Gate.Pair.Revision == q.Current.GetRevision() && q.Gate.Pair.Revision > 0 &&
		q.Key.InstallationID == s.key.InstallationID && q.Key.Address == pin.Address && q.Key.ComponentID == pin.ComponentID &&
		slices.Equal(q.ProtectedTargets, []store.FenceTarget{target}) && len(q.Current.GetSpec().GetDatabaseRequests()) == 0 &&
		q.Federation.GetClusterId() == pin.ClusterID && q.Federation.GetAudience() == pin.VaultAudience &&
		q.Federation.GetServiceAccountId() == pin.ServiceAccountID && q.Federation.GetClientId() == pin.ClientID &&
		expiry != nil && expiry.CheckValid() == nil && time.Now().Before(expiry.AsTime())
}
