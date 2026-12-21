// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"sync"

	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const installedWorkloadFenceFile = "/var/run/iori/workload-fence-readback/config.json"

type proxyWorkloadKey struct{}

// Each proxy owns one bounded client for the fence, guard, delivery and
// observation listeners. No evidence is cached. The client rereads its TLS
// generation for each request.
type proxyWorkloadSources struct {
	mu            sync.Mutex
	client        *workloadObservationClient
	owner         ReadOwner
	direct, fence bool
}

func (cfg *deploymentReadbackConfiguration) bindWorkloadObservations(ctx context.Context, fence bool) (*workloadObservationClient, error) {
	shared, _ := ctx.Value(proxyWorkloadKey{}).(*proxyWorkloadSources)
	if shared == nil {
		// An independent readback listener may open its own client.
		if cfg == nil || cfg.ControllerObservations == nil {
			return nil, nil
		}
		if !fence {
			return nil, workloadfence.ErrInvalid
		}
		return cfg.openWorkloadObservations()
	}
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if cfg == nil || cfg.ControllerObservations == nil {
		if shared.client != nil {
			return nil, workloadfence.ErrDenied
		}
		shared.direct = true
		return nil, nil
	}
	scope, err := cfg.observationScope()
	if err != nil || shared.direct {
		return nil, workloadfence.ErrDenied
	}
	owner := cfg.ControllerObservations.Owner
	if c := shared.client; c != nil {
		if c.scope != scope || c.timeout != cfg.Timeout.Value() || shared.owner != owner {
			return nil, workloadfence.ErrDenied
		}
	} else {
		c, err := cfg.openWorkloadObservations()
		if err != nil {
			return nil, err
		}
		shared.client, shared.owner = c, owner
	}
	shared.fence = shared.fence || fence
	return shared.client, nil
}

func validateProxyWorkloadSources(ctx context.Context) error {
	shared, _ := ctx.Value(proxyWorkloadKey{}).(*proxyWorkloadSources)
	if shared == nil {
		return workloadfence.ErrInvalid
	}
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if shared.client != nil && !shared.fence {
		return workloadfence.ErrInvalid
	}
	return nil
}
