//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeInstallationDiscoveryRequiresAvailableActiveTargets(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.poll(nil)
	builds, releases, provisions := f.builds.Load(), f.releases.Load(), f.provisions
	f.open()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		targetUnavailable := status.Error(codes.Unavailable, "fixture active target exchange unavailable")
		f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) {
			return nil, targetUnavailable
		}
		var failed int
		if err := f.controller.RunInstallation(ctx, pollTestInterval, func(Event) {}, func(err error) {
			if err != targetUnavailable {
				t.Errorf("accepted an unverified active target: %v", err)
			}
			failed++
			cancel()
		}); err != nil {
			t.Fatal(err)
		}
		if failed != 1 {
			t.Fatalf("expected an unavailable discovery, got %d events", failed)
		}
	})
	if f.builds.Load() != builds || f.releases.Load() != releases || f.provisions != provisions || f.posts.Load() != 1 {
		t.Fatal("an unavailable target reached its installed owner or native creation")
	}
}

func TestNativeInstallationDiscoveryRequiresExactActiveOwnerReadback(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.poll(nil)
	f.open()
	candidate := targetCandidate{summary: proto.CloneOf(f.live.GetTarget()), foreign: true}
	if err := f.controller.confirmNativeDiscovery(t.Context(), candidate); err != nil {
		t.Fatalf("exact active owner did not confirm discovery: %v", err)
	}
	var ownerReads int
	f.factory.Build = func(ctx context.Context, scope ownercontrol.Scope, component string,
		identity kubeobserve.ProfileIdentityQuery,
	) (InstallationWorkloadEnrollment, error) {
		prepared, err := f.build(ctx, scope, component, identity)
		if err != nil {
			return prepared, err
		}
		prepared.Owner.Transport = installationOwnerTestTransport(func(context.Context, []byte) ([]byte, int, error) {
			ownerReads++
			return nil, 503, nil
		})
		return prepared, nil
	}
	f.open()
	if err := f.controller.confirmNativeDiscovery(t.Context(), candidate); err == nil || !strings.Contains(err.Error(), "HTTP 503") || ownerReads != 1 {
		t.Fatalf("successful GetTarget without checked owner evidence was considered ready: %v, reads=%d", err, ownerReads)
	}
}

func TestNativeInstallationDiscoveryIsolatesEffect503AndRechecksRevocation(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.poll(nil)

	var effects atomic.Int32
	f.open()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started := time.Now()
		revoked := status.Error(codes.PermissionDenied, "fixture active target authorization revoked")
		var mu sync.Mutex
		var discovery context.Context
		workerReads := make(map[context.Context]int)
		list := f.reader.list
		f.reader.list = func(ctx context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
			mu.Lock()
			discovery = ctx
			mu.Unlock()
			return list(ctx, request)
		}
		f.reader.get = func(ctx context.Context, _ string) (*ioriv1.ControllerTarget, error) {
			mu.Lock()
			defer mu.Unlock()
			if ctx == discovery {
				if time.Since(started) >= installationDiscoveryRefresh {
					return nil, revoked
				}
			} else {
				workerReads[ctx]++
				if workerReads[ctx] == 3 {
					// Enrollment read and recheck succeeded. Fail the
					// effect's independent current-target check.
					effects.Add(1)
					return nil, status.Error(codes.Unavailable, "fixture effect preflight 503")
				}
			}
			return proto.CloneOf(f.live), nil
		}
		var ready, unready []time.Duration
		if err := f.controller.RunInstallation(ctx, pollTestInterval, func(Event) {}, func(err error) {
			switch err {
			case nil:
				ready = append(ready, time.Since(started))
			case revoked:
				unready = append(unready, time.Since(started))
				cancel()
			default:
				t.Errorf("target effect poisoned discovery: %v", err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ready, []time.Duration{0}) || !slices.Equal(unready, []time.Duration{installationDiscoveryRefresh}) ||
			effects.Load() < 1 {
			t.Fatalf("readiness %v, failed discovery %v, target 503 calls %d", ready, unready, effects.Load())
		}
	})
}

func TestInstallationReadinessSerializesPendingIdentityProvisioning(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	synctest.Test(t, func(t *testing.T) {
		pending := targetCandidate{summary: proto.CloneOf(f.live.GetTarget()), foreign: true}
		claimedActive := targetCandidate{summary: proto.CloneOf(pending.summary), foreign: true}
		claimedActive.summary.Mode = activeMode
		preparations := make(chan func(), 1)
		if err := f.controller.validateInstallationCandidate(t.Context(), claimedActive, preparations); !errors.Is(err, errTargetChanged) {
			t.Fatalf("active listing with a live pending assignment: %v", err)
		}
		finished := make(chan error)
		go func() {
			finished <- f.controller.validateInstallationCandidate(t.Context(), pending, preparations)
		}()
		prepare := <-preparations
		if f.provisions != 0 || f.builds.Load() != 0 {
			t.Fatal("discovery started provisioning outside the effects worker")
		}
		prepare()
		if err := <-finished; err != nil || f.provisions != 1 || f.builds.Load() != 1 || f.releases.Load() != 1 || f.posts.Load() != 0 {
			t.Fatalf("pending preparation error %v, provisions %d, builds %d, releases %d, creates %d",
				err, f.provisions, f.builds.Load(), f.releases.Load(), f.posts.Load())
		}
	})
}
