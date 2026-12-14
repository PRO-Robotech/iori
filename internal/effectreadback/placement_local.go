// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

type LocalPlacementConfig struct {
	InstallationID string
	ReaderURI      string
	Timeout        time.Duration
	Profiles       []FixedPlacementProfile
	Catalogue      []store.FenceTarget
}

// NewLocalPlacement binds both placement queries to the operator-configured
// API principal and the same sealed policies used by the legacy mTLS owner.
func NewLocalPlacement(ctx context.Context, cfg LocalPlacementConfig, seal PlacementSealer) (*PlacementClient, *AssignmentPlanner, error) {
	if !ownerhttp.ValidPeerURI(cfg.ReaderURI) {
		return nil, nil, errOwnerConfig
	}
	catalogue, err := assignmentTargetCatalogue(cfg.Catalogue)
	if err != nil {
		return nil, nil, err
	}
	owner, err := newPlacementOwner(ctx, cfg.InstallationID, cfg.Timeout, cfg.Profiles, seal)
	if err != nil {
		return nil, nil, err
	}
	resolver := &PlacementClient{installation: cfg.InstallationID, post: owner.localPost(placementPath, cfg.ReaderURI)}
	planner := &AssignmentPlanner{installation: cfg.InstallationID, post: owner.localPost(assignmentPlanPath, cfg.ReaderURI), catalogue: catalogue}
	return resolver, planner, nil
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
