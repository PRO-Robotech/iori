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
	mu     sync.Mutex
	client *workloadObservationClient
	owner  ReadOwner
	fence  bool
}

func proxyWorkloadRegistry(ctx context.Context) *proxyWorkloadSources {
	if ctx == nil {
		return nil
	}
	shared, _ := ctx.Value(proxyWorkloadKey{}).(*proxyWorkloadSources)
	return shared
}

func (cfg *deploymentReadbackConfiguration) bindWorkloadObservations(ctx context.Context, fenceListener bool) (*workloadObservationClient, error) {
	if cfg == nil {
		return nil, workloadfence.ErrInvalid
	}
	scope, err := cfg.observationScope()
	if err != nil {
		return nil, err
	}
	shared := proxyWorkloadRegistry(ctx)
	if shared == nil {
		// Only a proxy owns the lifetime of the local controller socket.
		// A standalone fence may use the API's mTLS publication.
		if !fenceListener || scope.Local {
			return nil, workloadfence.ErrInvalid
		}
		return cfg.openWorkloadObservations(ctx)
	}
	shared.mu.Lock()
	defer shared.mu.Unlock()
	source := cfg.ControllerObservations
	if c := shared.client; c != nil {
		if c.scope != scope || c.timeout != cfg.Timeout.Value() || c.local != source.LocalController || shared.owner != source.Owner {
			return nil, workloadfence.ErrDenied
		}
	} else {
		c, err := cfg.openWorkloadObservations(ctx)
		if err != nil {
			return nil, err
		}
		shared.client, shared.owner = c, source.Owner
	}
	shared.fence = shared.fence || fenceListener
	return shared.client, nil
}

func validateProxyWorkloadSources(ctx context.Context) error {
	shared := proxyWorkloadRegistry(ctx)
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
