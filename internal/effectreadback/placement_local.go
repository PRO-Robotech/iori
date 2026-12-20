// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

type LocalPlacementConfig struct {
	InstallationID  string
	ReaderURI       string
	Timeout         time.Duration
	Profiles        []FixedPlacementProfile
	Catalogue       []store.FenceTarget
	InitialWorkload *InitialWorkloadPlacement
}

// NewLocalPlacement binds both placement queries to the operator-configured
// API principal and the same sealed policies used by the legacy mTLS owner.
func NewLocalPlacement(ctx context.Context, cfg LocalPlacementConfig, seal PlacementSealer) (*PlacementClient, *AssignmentPlanner, error) {
	catalogue, err := assignmentTargetCatalogue(cfg.Catalogue)
	if err != nil {
		return nil, nil, err
	}
	if !wireIDPattern.MatchString(cfg.InstallationID) || cfg.Timeout < 0 || cfg.Timeout > 3*time.Second {
		return nil, nil, errOwnerConfig
	}
	resolver := &PlacementClient{installation: cfg.InstallationID}
	planner := &AssignmentPlanner{installation: cfg.InstallationID, catalogue: catalogue}
	var initial *initialWorkloadPlacement
	if cfg.InitialWorkload != nil {
		initial, err = newInitialWorkloadPlacement(*cfg.InitialWorkload, catalogue)
		if err != nil {
			return nil, nil, err
		}
	}
	if len(cfg.Profiles) != 0 || seal != nil || cfg.InitialWorkload == nil {
		if !ownerhttp.ValidPeerURI(cfg.ReaderURI) {
			return nil, nil, errOwnerConfig
		}
		owner, err := newPlacementOwner(ctx, cfg.InstallationID, cfg.Timeout, cfg.Profiles, seal)
		if err != nil {
			return nil, nil, err
		}
		if initial != nil {
			initial.exact = owner.profiles
		}
		resolver.post = owner.localPost(placementPath, cfg.ReaderURI)
		planner.post = owner.localPost(assignmentPlanPath, cfg.ReaderURI)
	}
	resolver.initialWorkload = initial
	planner.initialWorkload = initial
	return resolver, planner, nil
}

// InitialWorkloadPlacement pins one enrolled controller and one workload owner.
type InitialWorkloadPlacement struct {
	AccountID, ControllerID, TargetID string
	// JobTargetID enables the separate Job-only placement for foreign Projects.
	// The installed catalogue must include both its readback and proof trust.
	JobTargetID         string
	ControllerAvailable func(context.Context) (bool, error)
	// InstallationProjects also allows logical placement when the target Project
	// grants the controller access from a different Account.
	InstallationProjects bool
}

type initialWorkloadPlacement struct {
	config           InitialWorkloadPlacement
	policy           fixedPlacement
	jobTarget        store.FenceTarget
	jobTargetsDigest string
	exact            map[wireAddress]*fixedPlacement
}

func newInitialWorkloadPlacement(cfg InitialWorkloadPlacement, catalogue map[store.FenceTarget]struct{}) (*initialWorkloadPlacement, error) {
	target := store.FenceTarget{Kind: "workloads", TargetID: cfg.TargetID}
	if _, installed := catalogue[target]; !installed || !referencePattern.MatchString(cfg.AccountID) ||
		!referencePattern.MatchString(cfg.ControllerID) || cfg.ControllerAvailable == nil {
		return nil, errors.New("initial workload placement requires an exact Account, controller and provable workload target")
	}
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{target})
	if !ok {
		return nil, errOwnerConfig
	}
	placement := &initialWorkloadPlacement{
		config: cfg,
		policy: fixedPlacement{
			targets: targets, targetsDigest: digest,
			workloadTarget: target,
		},
	}
	if cfg.JobTargetID != "" {
		placement.jobTarget = store.FenceTarget{Kind: "jobs", TargetID: cfg.JobTargetID}
		if _, installed := catalogue[placement.jobTarget]; !installed || !cfg.InstallationProjects {
			return nil, errors.New("initial Job placement requires a provable Job target and an enrolled installation controller")
		}
		_, placement.jobTargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{placement.jobTarget})
	}
	return placement, nil
}

func (p *initialWorkloadPlacement) applies(address wireAddress) bool {
	return address.AccountID == p.config.AccountID && p.exact[address] == nil
}

func (o *placementOwner) localPost(path, reader string) placementPost {
	return func(ctx context.Context, body []byte) ([]byte, error) {
		if len(body) == 0 || len(body) > maxOwnerBodyBytes || ctx.Err() != nil {
			return nil, errUnresolvedTarget
		}
		ctx, cancel := context.WithTimeout(ctx, o.timeout)
		defer cancel()
		result, status := o.reply(ctx, path, reader, body)
		if status != http.StatusOK {
			return nil, errUnresolvedTarget
		}
		return result, nil
	}
}
