// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultpath"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

// ScopedGuardVerdict classifies the result of one live observation. Its zero
// value denotes unavailable evidence.
type ScopedGuardVerdict uint8

const (
	ScopedGuardDenied ScopedGuardVerdict = iota + 1
	ScopedGuardConfirmed
)

// ScopedGuardObserve receives an already verified proof and its digest on the
// verification request's context. The implementation must do the independent
// physical owner reads and close the same observation before confirming. Keep
// the request and its OAuth identity in-process. This callback does not consume
// the operation attempt or read Vault values.
type ScopedGuardObserve func(context.Context, workloadgrant.Request, string) (ScopedGuardVerdict, error)

// ScopedGuardRouteConfig binds the callback to one installed Deployment slot.
// Observation.Vault is the canonical metadata endpoint. The guard endpoint
// can select a distinct mount at the same Vault origin and namespace.
type ScopedGuardRouteConfig struct {
	Observation                                    ObservationInstallation
	Address                                        store.Address
	TargetID, ComponentID                          string
	NamespaceUID, ServiceAccountUID, DeploymentUID string
}

type scopedWorkloadRouteObserver struct {
	endpoint vaultkv.Endpoint
	config   ScopedGuardRouteConfig
	observe  ScopedGuardObserve
}

// NewScopedWorkloadRouteObserver installs the scoped readback for a Deployment
// guard. One route uses one observer for its entire lifetime.
func NewScopedWorkloadRouteObserver(endpoint vaultkv.Endpoint, cfg ScopedGuardRouteConfig, observe ScopedGuardObserve) (vaultpath.WorkloadProjectionReader, error) {
	installation, address := cfg.Observation, cfg.Address
	if observe == nil || !matchesGuardEndpoint(endpoint, installation.Vault) ||
		!jwsv1.ValidID(installation.InstallationID) || !jwsv1.ValidID(installation.ClusterID) ||
		!validReviewIssuer(installation.FederationAudience) || !jwsv1.ValidID(cfg.TargetID) || !reviewLabel.MatchString(cfg.ComponentID) ||
		!jwsv1.ValidID(address.AccountID) || !jwsv1.ValidID(address.ProjectID) ||
		!jwsv1.ValidApplicationID(address.ApplicationID) || !jwsv1.ValidEnvironmentID(address.EnvironmentID) ||
		!jwsv1.ValidJTI(cfg.NamespaceUID) || !jwsv1.ValidJTI(cfg.ServiceAccountUID) || !jwsv1.ValidJTI(cfg.DeploymentUID) {
		return nil, ErrApprovalUnavailable
	}
	return &scopedWorkloadRouteObserver{endpoint: endpoint, config: cfg, observe: observe}, nil
}

func (o *scopedWorkloadRouteObserver) ConfirmWorkloadRead(ctx context.Context, req workloadgrant.Request, proofDigest string) (bool, error) {
	if valid, err := checkGuardRead(req, proofDigest, o.endpoint); !valid {
		return false, err
	}
	if !o.matchesSlot(req) {
		return false, nil
	}
	if ctx == nil || ctx.Err() != nil || !time.Now().Before(req.Deadline) {
		return false, ErrApprovalUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, req.Deadline)
	defer cancel()

	// Keep the original selected keys private to the guard even if the
	// observer adjusts the working copy while comparing owner metadata.
	req.Keys = slices.Clone(req.Keys)
	verdict, err := o.observe(ctx, req, proofDigest)
	if err != nil || ctx.Err() != nil || !time.Now().Before(req.Deadline) {
		return false, ErrApprovalUnavailable
	}
	switch verdict {
	case ScopedGuardConfirmed:
		// Compare replaceable workload UIDs after the current observation.
		scope := req.Approval.Scope
		return scope.NamespaceUID == o.config.NamespaceUID && scope.ServiceAccountUID == o.config.ServiceAccountUID &&
			req.Approval.RootControllerUID == o.config.DeploymentUID, nil
	case ScopedGuardDenied:
		return false, nil
	default:
		return false, ErrApprovalUnavailable
	}
}

func (o *scopedWorkloadRouteObserver) matchesSlot(req workloadgrant.Request) bool {
	approval, cfg := req.Approval, o.config
	scope, installation := approval.Scope, cfg.Observation
	address := store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID,
		ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}
	return approval.Job == (workloadgrant.JobProvenance{}) &&
		scope.InstallationID == installation.InstallationID && scope.ClusterID == installation.ClusterID &&
		address == cfg.Address && scope.ComponentID == cfg.ComponentID && approval.FenceTargetID == cfg.TargetID &&
		req.Token.Issuer == installation.FederationAudience
}

func matchesGuardEndpoint(endpoint, primary vaultkv.Endpoint) bool {
	guard := primary
	guard.KVMount = endpoint.KVMount
	return endpoint.AuthMode == vaultkv.AuthProtectedOAuth && endpoint.Validate() == nil &&
		primary.Validate() == nil && endpoint == guard
}

func checkGuardRead(req workloadgrant.Request, proofDigest string, endpoint vaultkv.Endpoint) (bool, error) {
	if !workloaddelivery.ValidMaterialDigest(proofDigest) || !jwsv1.ValidJTI(req.AttemptID) {
		return false, ErrApprovalUnavailable
	}
	return endpoint == req.Endpoint && req.Reference.Valid() && strings.HasPrefix(req.Reference.Path, endpoint.KVMount+"/data/"), nil
}
