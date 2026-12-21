// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/service"
)

func routeControllerRequest() referencemeta.RouteRequest {
	q := referencemeta.RouteRequest{InstallationID: "kind", RequestID: "request", Queries: []service.RouteQuery{{ComponentID: "notes", RouteID: "ingress", RouteVersion: "v1"}}}
	q.Actor.SubjectID = "original-user"
	q.Actor.ExpiresAt = time.Now().Add(time.Minute)
	return q
}

func TestRouteReferenceControllerOwnsObservations(t *testing.T) {
	type requestIdentity struct{}
	ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), requestIdentity{}, "request value"), 3*time.Second)
	defer cancel()
	q := routeControllerRequest()
	q.Actor.ExpiresAt = time.Now().Add(2 * time.Second)
	var calls atomic.Int32
	probe, stop := startRouteReferenceController(t.Context(), "kind", func(run context.Context, req referencemeta.RouteRequest) ([]referencemeta.RouteProbeResult, error) {
		deadline, ok := run.Deadline()
		if !ok || deadline.After(q.Actor.ExpiresAt) || req.Actor.SubjectID != "" || req.RequestID != "" || run.Value(requestIdentity{}) != nil ||
			req.InstallationID != q.InstallationID || len(req.Queries) != 1 || req.Queries[0] != q.Queries[0] {
			return nil, errors.New("controller received request credentials or changed the query budget")
		}
		state := referencemeta.RouteAdmitted
		if calls.Add(1) > 1 {
			state = referencemeta.RouteRejected
		}
		out := []referencemeta.RouteProbeResult{{Query: req.Queries[0], State: state}}
		req.Queries[0].RouteID = "changed"
		return out, nil
	})
	defer stop()
	for _, want := range []referencemeta.RouteProbeState{referencemeta.RouteAdmitted, referencemeta.RouteRejected} {
		got, err := probe(ctx, q)
		if err != nil || len(got) != 1 || got[0].Query != q.Queries[0] || got[0].State != want || q.Queries[0].RouteID != "ingress" {
			t.Fatalf("route evidence: %v, %v", got, err)
		}
	}
	for _, change := range []func(*referencemeta.RouteRequest){
		func(q *referencemeta.RouteRequest) { q.Actor.ExpiresAt = time.Now().Add(-time.Second) },
		func(q *referencemeta.RouteRequest) { q.InstallationID = "foreign" },
		func(q *referencemeta.RouteRequest) { q.Queries = nil },
	} {
		wrong := q
		change(&wrong)
		if got, err := probe(ctx, wrong); err == nil || got != nil {
			t.Fatal("accepted invalid route request")
		}
	}
	stop()
	if got, err := probe(ctx, q); err == nil || got != nil || calls.Load() != 2 {
		t.Fatal("repeated or reused a stopped controller's decision")
	}
}

func TestRouteReferenceControllerCancellation(t *testing.T) {
	for _, source := range []string{"caller", "controller"} {
		t.Run(source, func(t *testing.T) {
			live, shutdown := context.WithCancel(t.Context())
			defer shutdown()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			begun, returned := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			probe, stop := startRouteReferenceController(live, "kind", func(ctx context.Context, _ referencemeta.RouteRequest) ([]referencemeta.RouteProbeResult, error) {
				if calls.Add(1) == 1 {
					close(begun)
				}
				<-ctx.Done()
				close(returned)
				return nil, ctx.Err()
			})
			defer stop()
			reply := make(chan error, 1)
			go func() { _, err := probe(ctx, routeControllerRequest()); reply <- err }()
			select {
			case <-begun:
			case <-time.After(2 * time.Second):
				t.Fatal("observation did not begin")
			}
			if source == "caller" {
				cancel()
			} else {
				shutdown()
			}
			select {
			case <-returned:
			case <-time.After(2 * time.Second):
				t.Fatal("orphaned read")
			}
			if err := <-reply; !errors.Is(err, context.Canceled) || calls.Load() != 1 {
				t.Fatalf("canceled batch: %v", err)
			}
		})
	}
}

func TestRouteControllerCannotOpenAsProxyProfile(t *testing.T) {
	if _, _, err := OpenRouteReferenceController(WithProxyAPIs(t.Context()), "unused"); err == nil || !strings.Contains(err.Error(), "standalone controller") {
		t.Fatalf("proxy role reached route credentials: %v", err)
	}
}
