//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeInstallationReadinessDistinguishesTargetAndListingFailures(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.poll(nil)
	builds, releases, provisions := f.builds, f.releases, f.provisions
	f.open()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started := time.Now()
		targetUnavailable := status.Error(codes.Unavailable, "fixture target exchange unavailable")
		listUnavailable := errors.New("fixture assignment listing unavailable")
		list := f.reader.list
		f.reader.list = func(ctx context.Context, request *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
			if time.Since(started) == 2*time.Second {
				return nil, listUnavailable
			}
			return list(ctx, request)
		}
		f.reader.get = func(context.Context, string) (*ioriv1.ControllerTarget, error) {
			return nil, targetUnavailable
		}
		var successful []time.Duration
		var failures []time.Duration
		perTarget := 0
		if err := f.controller.RunInstallation(ctx, pollTestInterval, func(event Event) {
			if event.Err == targetUnavailable {
				perTarget++
			} else if event.Err != listUnavailable {
				t.Errorf("unexpected target diagnostic: %v", event.Err)
			}
		}, func(err error) {
			switch err {
			case nil:
				successful = append(successful, time.Since(started))
				if time.Since(started) == 3*time.Second {
					cancel()
				}
			case listUnavailable:
				failures = append(failures, time.Since(started))
			default:
				t.Errorf("unexpected discovery failure: %v", err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(successful, []time.Duration{0, time.Second, 3 * time.Second}) ||
			!slices.Equal(failures, []time.Duration{2 * time.Second}) || perTarget < 1 {
			t.Fatalf("complete scans %v, discovery failures %v, target retries %d", successful, failures, perTarget)
		}
	})
	if f.builds != builds || f.releases != releases || f.provisions != provisions || f.posts.Load() != 1 {
		t.Fatal("an unavailable target reached its installed owner or native creation")
	}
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
		if f.provisions != 0 || f.builds != 0 {
			t.Fatal("discovery started provisioning outside the effects worker")
		}
		prepare()
		if err := <-finished; err != nil || f.provisions != 1 || f.builds != 1 || f.releases != 1 || f.posts.Load() != 0 {
			t.Fatalf("pending preparation error %v, provisions %d, builds %d, releases %d, creates %d",
				err, f.provisions, f.builds, f.releases, f.posts.Load())
		}
	})
}
