// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type proxyJobFactsKey struct{}

// The proxy opens all listeners before serving any of them. Bind delivery,
// the guard and the plan API to one installation-local channel in either
// startup order. Different proxy processes never share a global singleton.
type proxyJobFacts struct {
	mu      sync.Mutex
	creator string
	server  [sha256.Size]byte
	source  *jobInstallationAPI
}

func WithProxyAPIs(parent context.Context) context.Context {
	ctx := context.WithValue(WithProxyIngressAPI(parent), proxyJobFactsKey{}, &proxyJobFacts{})
	return context.WithValue(ctx, proxyWorkloadKey{}, &proxyWorkloadSources{})
}

func bindProxyJobFacts(ctx context.Context, creator string, server [sha256.Size]byte, source *jobInstallationAPI) (*proxyJobFacts, error) {
	hub, _ := ctx.Value(proxyJobFactsKey{}).(*proxyJobFacts)
	if hub == nil || !jwsv1.ValidJTI(creator) || server == ([sha256.Size]byte{}) {
		return nil, errors.New("native Job observation requires the integrated proxy and its installed identity")
	}
	hub.mu.Lock()
	defer hub.mu.Unlock()
	if hub.creator != "" && (hub.creator != creator || hub.server != server) {
		return nil, errors.New("native Job consumers must pin the same plan server and Pod creator")
	}
	if source != nil {
		if hub.source != nil || source.creator != creator || source.observe == nil {
			return nil, errors.New("native Job observation requires one matching plan authority")
		}
		hub.source = source
	}
	hub.creator, hub.server = creator, server
	return hub, nil
}

func (h *proxyJobFacts) reader() *jobInstallationAPI {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.source
}

// ValidateProxyAPIs checks the in-process wiring once, before the first bind.
func ValidateProxyAPIs(ctx context.Context) error {
	if err := validateProxyWorkloadSources(ctx); err != nil {
		return err
	}
	hub, _ := ctx.Value(proxyJobFactsKey{}).(*proxyJobFacts)
	if hub == nil {
		return errors.New("missing private proxy API registry")
	}
	hub.mu.Lock()
	defer hub.mu.Unlock()
	if hub.creator != "" && hub.source == nil {
		return errors.New("native Job delivery requires the plan observation API")
	}
	return nil
}
