//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
)

func TestRoutedSuccessorPublishesFullPoolAndResolvesLostReply(t *testing.T) {
	f := newPublishingSuccessorFixture(t)
	f.sampleIDs = []string{"b-pod-1"}
	f.poll(errRoutedSample)
	if f.entry().Phase != settledSuccessor || len(f.publications) != 0 || !*f.slot().Accepting {
		t.Fatal("partial readiness reached the route CAS")
	}
	f.sampleIDs = []string{"b-pod-1", "b-pod-2"}
	f.slot().InFlight = 1
	f.advanceDuringSample = true
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	attempt := f.entry()
	if attempt.Phase != attemptedSuccessorPool || attempt.Pool.ExpectedEdge != 3 || f.pool != attempt.Pool.CommandID ||
		f.edge != 4 || !*f.candidate().Accepting || *f.slot().Accepting || f.slot().InFlight != 1 {
		t.Fatal("CAS failed to use the fresh edge or preserve admitted traffic")
	}
	f.edge++
	f.slot().InFlight = 0
	f.restart()
	f.pollQuietly()
	f.pollQuietly()
	if entry := f.entry(); entry.Phase != publishedSuccessorPool || !reflect.DeepEqual(entry.Pool, attempt.Pool) ||
		f.successorSamples != 2 || len(f.publications) != 1 || len(f.resolutions) != 1 || f.executions != 1 {
		t.Fatal("recovery repeated work, lost the original publication, or ignored the draining edge change")
	}
}

func TestRoutedSuccessorReplaysOnlyTheExactFreshPublication(t *testing.T) {
	f := newPublishingSuccessorFixture(t)
	f.skipPublication = true
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	before := f.entry()
	f.skipPublication = false
	f.restart()
	f.pollQuietly()
	if entry := f.entry(); entry.Phase != publishedSuccessorPool || !reflect.DeepEqual(entry.Pool, before.Pool) ||
		f.successorSamples != 1 || len(f.publications) != 2 || !bytes.Equal(f.publications[0], f.publications[1]) || len(f.resolutions) != 0 {
		t.Fatal("fresh replay used something other than the original owner command")
	}
}

func TestRoutedSuccessorRequiresDurableExpiryBeforeResamplingOnNewEdge(t *testing.T) {
	f := newPublishingSuccessorFixture(t)
	f.skipPublication = true
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	before := f.entry()
	f.edge++
	f.restart()
	f.poll(errRoutedPoolUnknown)
	if entry := f.entry(); !reflect.DeepEqual(entry, before) || f.successorSamples != 1 || len(f.publications) != 1 ||
		len(f.resolutions) != 1 || f.pool != f.priorPool {
		t.Fatal("edge advance replaced an unknown command or the prior serving pool")
	}
	f.clock = f.clock.Add(routeledger.PoolObservationLifetime)
	f.lose = "resolve-publish-pool"
	f.restart()
	f.poll(errTransportLost)
	if entry := f.entry(); !reflect.DeepEqual(entry, before) || f.successorSamples != 1 || len(f.resolutions) != 2 {
		t.Fatal("lost expiry reply allowed the next attempt")
	}
	f.restart()
	f.pollQuietly()
	sealed := f.entry()
	if sealed.Phase != settledSuccessor || sealed.Pool != nil || sealed.LastExpired == nil ||
		sealed.LastExpired.CommandID != before.Pool.CommandID || f.successorSamples != 1 || len(f.resolutions) != 3 ||
		!bytes.Equal(f.resolutions[0], f.resolutions[1]) || !bytes.Equal(f.resolutions[1], f.resolutions[2]) {
		t.Fatal("durable expiry did not resolve the exact original bytes before resampling")
	}
	f.skipPublication = false
	f.pollQuietly()
	after := f.entry()
	if after.Phase != publishedSuccessorPool || after.Pool.CommandID == before.Pool.CommandID || after.Pool.ExpectedEdge != before.Pool.ExpectedEdge+1 ||
		f.successorSamples != 2 || len(f.publications) != 2 || f.executions != 1 || !*f.candidate().Accepting {
		t.Fatal("settled candidate did not refresh its selection on the current edge")
	}
}

func TestRoutedSuccessorRequiresExactLivePoolAfterAppliedReceipt(t *testing.T) {
	f := newPublishingSuccessorFixture(t)
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	before := f.entry()
	f.pool = "other-live-publication"
	f.edge++
	f.restart()
	f.poll(errRoutedState)
	if entry := f.entry(); !reflect.DeepEqual(entry, before) || !*f.candidate().Accepting ||
		f.successorSamples != 1 || len(f.resolutions) != 1 || len(f.publications) != 1 {
		t.Fatal("an applied receipt confirmed a different live pool or allowed a new command")
	}
}

func TestRoutedSuccessorKeepsUnresolvedPublicationAcrossRevisionAdvance(t *testing.T) {
	f := newPublishingSuccessorFixture(t)
	f.skipPublication = true
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	before := f.entry()
	f.setRevision(4)
	f.restart()
	f.poll(errRoutedPoolUnknown)
	if entry := f.entry(); !reflect.DeepEqual(entry, before) || len(f.publications) != 1 || len(f.resolutions) != 0 ||
		f.executions != 1 || f.successorSamples != 1 || f.pool != f.priorPool {
		t.Fatal("new fence attempted to supersede an unresolved old publication")
	}
}

type publishingSuccessorFixture struct {
	*routedSuccessorFixture
	clock                     time.Time
	sampleIDs                 []string
	successorSamples          int
	advanceDuringSample       bool
	skipPublication           bool
	publications, resolutions [][]byte
	appliedID                 string
	appliedEdge               int64
	expiredID                 string
	expiredAt                 time.Time
}

func newPublishingSuccessorFixture(t *testing.T) *publishingSuccessorFixture {
	t.Helper()
	staging := newRoutedSuccessorFixture(t)
	f := &publishingSuccessorFixture{routedSuccessorFixture: staging, sampleIDs: []string{"b-pod-1", "b-pod-2"}}
	f.enrollment.RoutedBootstrap.Successor.Sampler = f
	f.enrollment.Owners[1].Transport = ordinaryOwnerTransportFunc(f.routeControl)
	f.setRevision(3)
	f.restart()
	f.poll(nil)
	f.clock = time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	if f.entry().Phase != settledSuccessor || f.successorSamples != 0 || f.pool != f.priorPool {
		t.Fatal("publication sampling started before the separate effect settlement")
	}
	return f
}

func (f *publishingSuccessorFixture) restart() {
	f.routedSuccessorFixture.restart()
	f.controller.now = func() time.Time {
		if f.clock.IsZero() {
			return time.Now()
		}
		return f.clock
	}
}

func (f *publishingSuccessorFixture) Sample(_ context.Context, scope routeledger.Scope, target string, request rolloutsampler.Request) (rolloutsampler.Observation, error) {
	f.t.Helper()
	f.assertPriorPool()
	installed, _, err := selectRoutedBootstrap(f.live, f.enrollment)
	entry := f.entry()
	i := entry.Intent
	if err != nil || scope != installed.scope || target != i.TargetID || request.Replicas != i.Replicas ||
		!slices.Equal(request.ProtectedTargets, targets(f.enrollment)) || f.candidate().Result != routeledger.SlotApplied ||
		request.Fence != (routeledger.Fence{Generation: i.Pair.Generation, Revision: i.Pair.Revision,
			ControllerID: f.owners[1].scope.ControllerID, TargetsDigest: i.Pair.Digest}) {
		f.t.Fatal("publication sampled outside the exact installed successor, pair, or inventory")
	}
	f.successorSamples++
	if f.advanceDuringSample {
		f.edge++
		f.advanceDuringSample = false
	}
	return rolloutsampler.Observation{SnapshotID: "bound-b-snapshot-" + strconv.Itoa(f.successorSamples),
		Selection: routeledger.PoolSelection{InstanceIDs: slices.Clone(f.sampleIDs), ObservedAt: f.clock}}, nil
}

func (f *publishingSuccessorFixture) routeControl(ctx context.Context, raw []byte) ([]byte, int, error) {
	f.t.Helper()
	owner := f.owners[1]
	request := f.request(raw, owner)
	if request.Action != "publish-pool" && request.Action != "resolve-publish-pool" {
		return f.routedSuccessorFixture.routeControl(ctx, raw)
	}
	entry := f.entry()
	pool := entry.Pool
	if entry.Phase != attemptedSuccessorPool || pool == nil || request.Pair == nil || *request.Pair != owner.pair ||
		*request.Pair != entry.Intent.Pair || request.ExpectedEdge != pool.ExpectedEdge || request.CommandID != pool.CommandID ||
		request.ObservedAt != pool.ObservedAt || !slices.Equal(request.InstanceIDs, pool.InstanceIDs) {
		f.t.Fatal("pool operation changed the fsynced command, pair, edge, or selection")
	}
	reply := map[string]any{"version": 1, "action": request.Action}
	if request.Action == "publish-pool" {
		f.assertPriorPool()
		if request.ExpectedEdge != f.edge || !pool.fresh(f.clock) || len(pool.InstanceIDs) != int(entry.Intent.Replicas) {
			f.t.Fatal("publication submitted stale evidence or a different CAS edge")
		}
		f.publications = append(f.publications, bytes.Clone(raw))
		if !f.skipPublication {
			f.edge++
			f.appliedID, f.appliedEdge, f.pool = pool.CommandID, f.edge, pool.CommandID
			*f.slot().Accepting, *f.candidate().Accepting = false, true
		}
		reply["edgeVersion"] = strconv.FormatInt(request.ExpectedEdge+1, 10)
	} else {
		f.resolutions = append(f.resolutions, bytes.Clone(raw))
		original := f.request(f.publications[len(f.publications)-1], owner)
		original.Action, original.IntentDigest = request.Action, request.IntentDigest
		if !reflect.DeepEqual(request, original) || !digestPattern.MatchString(request.IntentDigest) {
			f.t.Fatal("receipt requested for a different publication")
		}
		resolution := routedPoolResolution{CommandID: pool.CommandID, IntentDigest: request.IntentDigest}
		switch {
		case f.appliedID == pool.CommandID:
			resolution.State, resolution.EdgeVersion = routeledger.PoolApplied, f.appliedEdge
		case pool.expired(f.clock):
			if f.expiredID != pool.CommandID {
				f.expiredID, f.expiredAt = pool.CommandID, f.clock
			}
			resolution.State, resolution.ExpiredAt = routeledger.PoolExpiredUnapplied, f.expiredAt.Format(ownerTimeLayout)
		default:
			return nil, http.StatusConflict, nil
		}
		reply["resolution"] = resolution
	}
	if f.lost(request.Action) {
		return nil, 0, errTransportLost
	}
	response, err := ownercontrol.Wrap(owner.scope, reply)
	return response, http.StatusOK, err
}
