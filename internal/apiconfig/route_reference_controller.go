// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
)

// One request is one observation, never a persisted command. Each batch has
// already passed the API peer and Kaname checks. Only logical selectors,
// cancellation and the remaining time budget cross into the controller.
type routeObservation struct {
	queries []service.RouteQuery
	ctx     context.Context
	result  chan routeObservationResult
}

type routeObservationResult struct {
	states []referencemeta.RouteProbeResult
	err    error
}

// Use a bounded set of readers for the two sweeps over the same named objects.
// No periodic list, shared result or retry is valid evidence for another write.
func startRouteReferenceController(lifetime context.Context, installation string, reconcile referencemeta.RouteProbe) (referencemeta.RouteProbe, func()) {
	live, cancel := context.WithCancel(lifetime)
	incoming := make(chan routeObservation)
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			for {
				select {
				case <-live.Done():
					return
				case task := <-incoming:
					if task.ctx.Err() != nil {
						continue
					}
					states, err := reconcile(task.ctx, referencemeta.RouteRequest{InstallationID: installation, Queries: task.queries})
					task.result <- routeObservationResult{states: states, err: err}
				}
			}
		})
	}
	probe := func(ctx context.Context, request referencemeta.RouteRequest) ([]referencemeta.RouteProbeResult, error) {
		deadline, ok := ctx.Deadline()
		if !ok || request.InstallationID != installation || len(request.Queries) == 0 || ctx.Err() != nil || live.Err() != nil {
			return nil, errors.New("route observation unavailable")
		}
		if request.Actor.ExpiresAt.Before(deadline) {
			deadline = request.Actor.ExpiresAt
		}
		scoped, stop := context.WithDeadline(live, deadline)
		stopRequest := context.AfterFunc(ctx, stop)
		defer stopRequest()
		defer stop()
		if scoped.Err() != nil {
			return nil, scoped.Err()
		}
		task := routeObservation{queries: slices.Clone(request.Queries), ctx: scoped, result: make(chan routeObservationResult, 1)}
		select {
		case incoming <- task:
		case <-scoped.Done():
			return nil, scoped.Err()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		select {
		case result := <-task.result:
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := scoped.Err(); err != nil {
				return nil, err
			}
			if !time.Now().Before(deadline) {
				return nil, errors.New("route observation expired")
			}
			return result.states, result.err
		case <-scoped.Done():
			return nil, scoped.Err()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return probe, func() { cancel(); workers.Wait() }
}
