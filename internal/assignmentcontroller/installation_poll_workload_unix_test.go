//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstallationReadinessRechecksActiveFactoryEnrollment(t *testing.T) {
	f := newInstallationWorkloadFixture(t)
	f.open()
	f.poll(nil)
	builds, releases, provisions := f.builds, f.releases, f.provisions

	var fixtureMu sync.Mutex
	f.factory.Build = func(ctx context.Context, scope ownercontrol.Scope, component string, identity kubeobserve.ProfileIdentityQuery) (InstallationWorkloadEnrollment, error) {
		fixtureMu.Lock()
		defer fixtureMu.Unlock()
		prepared, err := f.build(ctx, scope, component, identity)
		release := prepared.Release
		prepared.Release = func() {
			fixtureMu.Lock()
			defer fixtureMu.Unlock()
			release()
		}
		return prepared, err
	}
	f.open()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started := time.Now()
		working := make(chan struct{})
		withdrawn := errors.New("fixture revoked the target during the enrollment recheck")
		var reads atomic.Int32
		f.reader.get = func(ctx context.Context, _ string) (*ioriv1.ControllerTarget, error) {
			switch reads.Add(1) {
			case 3:
				close(working)
				<-ctx.Done()
				return nil, ctx.Err()
			case 5:
				return nil, withdrawn
			default:
				return proto.CloneOf(f.live), nil
			}
		}
		go func() {
			<-working
			time.Sleep(130 * time.Second)
			cancel()
		}()
		var confirmed, failures []time.Duration
		if err := f.controller.RunInstallation(ctx, pollTestInterval, func(event Event) {
			if !errors.Is(event.Err, context.Canceled) && event.Err != withdrawn {
				t.Errorf("unexpected reconciliation event: %+v", event)
			}
		}, func(err error) {
			switch err {
			case nil:
				confirmed = append(confirmed, time.Since(started))
			case withdrawn:
				failures = append(failures, time.Since(started))
			default:
				t.Errorf("unexpected discovery error: %v", err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(confirmed, []time.Duration{0, 46 * time.Second, 91 * time.Second}) ||
			!slices.Equal(failures, []time.Duration{45 * time.Second}) || reads.Load() != 9 {
			t.Fatalf("confirmed %v, failures %v, target reads %d", confirmed, failures, reads.Load())
		}
	})
	if f.builds != builds+4 || f.releases != releases+4 || f.provisions != provisions || f.posts.Load() != 1 {
		t.Fatalf("refresh retained an owner or issued native writes: builds %d, releases %d, provisions %d, creates %d",
			f.builds-builds, f.releases-releases, f.provisions-provisions, f.posts.Load())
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
