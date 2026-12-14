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

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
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

func TestRoutedSuccessorRollsBackToAWithoutRecreatingJob(t *testing.T) {
	boot := newRoutedFixture(t)
	jobs := attachOpenJobs(t, boot.fixture)
	const runKey = "Rollback.Run.v1"
	originalWeb := proto.CloneOf(boot.live.Current.Spec.Components[0])
	setJobDeclaration(t, boot.live, runKey, originalWeb)
	boot.restart()
	f := attachPublishingSuccessorFixture(attachRoutedSuccessorFixture(boot))
	originalJob := jobs.runs[runKey]
	if originalJob.SourceRevision != 2 || len(jobs.runs) != 1 {
		t.Fatal("bootstrap did not record the original Job run")
	}
	forwardWeb := proto.CloneOf(originalWeb)
	forwardWeb.Image = "registry.example/workload@" + testWorkloadDigest("b")
	f.setRevision(3)
	setJobDeclaration(t, f.live, runKey, forwardWeb)
	f.restart()
	f.poll(nil)
	f.slot().InFlight = 1
	f.clock = time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	f.pollQuietly()
	forward := f.entry()
	if forward.Phase != publishedSuccessorPool || !*f.slots[1].Accepting || f.slot().InFlight != 1 {
		t.Fatal("forward switch did not leave A's old request draining")
	}
	f.selectStandby(0)
	f.setRevision(4)
	setJobDeclaration(t, f.live, runKey, originalWeb)
	f.candidate().DeploymentUID = "foreign-rollback-deployment"
	f.poll(errOwnerResponse)
	f.candidate().DeploymentUID = f.settings.Slots[0].DeploymentUID
	f.pollQuietly()
	if f.preparations != 1 || f.executions != 1 || f.reservations != 1 || f.pool != forward.Pool.CommandID {
		t.Fatal("rollback prepared an unpinned or still-draining A")
	}
	f.candidate().InFlight = 0
	f.edge++
	f.lose = "execute"
	f.poll(errTransportLost)
	staging := f.entry()
	if staging.Phase != executeSuccessor || staging.Intent.TargetID != f.slot().TargetID ||
		staging.Intent.Serving.TargetID != f.slots[1].TargetID || staging.Intent.PreviousEpoch != 1 || f.pool != forward.Pool.CommandID {
		t.Fatalf("rollback chose the wrong physical slot, epoch, or serving pool: %+v", staging)
	}
	f.restart()
	f.pollQuietly()
	if f.entry().Phase != settledSuccessor || f.slot().Epoch != 2 || f.executions != 2 || f.settlements != 2 ||
		!*f.serving().Accepting || *f.candidate().Accepting || f.pool != forward.Pool.CommandID {
		t.Fatal("rollback re-executed A or stopped the B pool during effect recovery")
	}
	f.clock = time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	f.sampleIDs = []string{"a-pod-1", "a-pod-2"}
	f.serving().InFlight = 1
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	rollback := f.entry()
	if rollback.Phase != attemptedSuccessorPool || !slices.Equal(rollback.Pool.InstanceIDs, f.sampleIDs) ||
		f.pool != rollback.Pool.CommandID || !*f.candidate().Accepting || *f.serving().Accepting || f.serving().InFlight != 1 {
		t.Fatal("rollback did not publish the exact A sample or dropped B's admitted request")
	}
	f.restart()
	f.pollQuietly()
	f.pollQuietly()
	if confirmed := f.entry(); confirmed.Phase != publishedSuccessorPool || !reflect.DeepEqual(confirmed.Pool, rollback.Pool) ||
		f.successorSamples != 2 || len(f.publications) != 2 || len(f.resolutions) != 1 || f.preparations != 2 ||
		f.reservations != 2 || f.executions != 2 || f.settlements != 2 || len(jobs.runs) != 1 || jobs.runs[runKey] != originalJob {
		t.Fatal("reverse receipt recovery replayed the rollout or recreated the original Job")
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

func TestRoutedSuccessorConfirmsFencedPublicationBeforeStagingNewRevision(t *testing.T) {
	f := newPublishingSuccessorFixture(t)
	f.skipPublication = true
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	before := f.entry()
	f.setRevision(4)
	f.lose = "resolve-prior-publish-pool"
	f.restart()
	f.poll(errTransportLost)
	if entry := f.entry(); !reflect.DeepEqual(entry, before) || len(f.priorResolutions) != 1 ||
		len(f.publications) != 1 || len(f.resolutions) != 0 || f.executions != 1 || f.successorSamples != 1 || f.pool != f.priorPool {
		t.Fatal("new fence superseded an old publication without retaining its terminal receipt")
	}
	f.restart()
	f.pollQuietly()
	historical := f.entry()
	if historical.Phase != historicalSuccessorPool || historical.PriorResolution == nil ||
		historical.PriorResolution.Resolution.State != routeledger.PoolFencedUnapplied ||
		historical.PriorResolution.CurrentPair != f.owners[1].pair || !reflect.DeepEqual(historical.Pool, before.Pool) ||
		len(f.priorResolutions) != 2 || !bytes.Equal(f.priorResolutions[0], f.priorResolutions[1]) ||
		f.preparations != 1 || f.reservations != 1 || f.executions != 1 || f.successorSamples != 1 || len(f.publications) != 1 {
		t.Fatal("historical acknowledgement changed the command or staged new work in the same poll")
	}
	f.restart()
	f.pollQuietly()
	after := f.entry()
	if after.Phase != settledSuccessor || after.Intent.Pair != f.owners[1].pair || after.Intent.Pair.Revision != 4 ||
		after.Intent.PreviousEpoch != before.Intent.PreviousEpoch+1 || after.PriorResolution != nil ||
		len(f.priorResolutions) != 2 || f.preparations != 2 || f.reservations != 2 || f.executions != 2 ||
		f.successorSamples != 1 || len(f.publications) != 1 || f.pool != f.priorPool || !*f.slot().Accepting {
		t.Fatal("authorized revision did not stage from the settled predecessor epoch")
	}
}

func TestRoutedSuccessorAppliedBeforeHandoffRemainsHistoricalWhileServing(t *testing.T) {
	f := newPublishingSuccessorFixture(t)
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	before := f.entry()
	if f.pool != before.Pool.CommandID || !*f.candidate().Accepting {
		t.Fatal("the predecessor publication did not actually switch the live slot")
	}
	unusedReadback := &routedStatusFixture{}
	f.enrollment.RoutedStatus = &RoutedStatusProfile{
		Endpoint: "https://web.example.test/", EvidenceTargetID: f.settings.BootstrapTargetID,
		Capture: unusedReadback, Readback: unusedReadback, SuccessorReadback: unusedReadback,
	}
	f.enrollment.StatusReporter = statusReportFunc(func(context.Context, *ioriv1.ReportStatusRequest, string) (*operation.Operation, error) {
		t.Fatal("a historical publication was submitted as current status")
		return nil, nil
	})
	spec := proto.CloneOf(f.live.Current)
	spec.Revision = 4
	f.setTarget(pendingMode, 2, 4)
	f.live.Current = spec
	f.restart()
	f.poll(errRoutedStatusEvidence)
	historical := f.entry()
	if historical.Phase != historicalSuccessorPool || historical.PriorResolution == nil ||
		historical.PriorResolution.CurrentPair.Generation != 2 || historical.PriorResolution.CurrentPair.Revision != 4 ||
		historical.PriorResolution.Resolution.State != routeledger.PoolApplied ||
		historical.PriorResolution.Resolution.EdgeVersion != before.Pool.ExpectedEdge+1 ||
		!reflect.DeepEqual(historical.Pool, before.Pool) || f.pool != before.Pool.CommandID || !*f.candidate().Accepting {
		t.Fatal("handoff treated a historical applied receipt as a current publication")
	}
	// A later B pool is independent of the old receipt as well.
	f.pool = "later-pool"
	f.edge++
	f.selectStandby(0)
	f.candidate().InFlight = 1
	f.restart()
	f.poll(errRoutedStatusEvidence)
	if after := f.entry(); !reflect.DeepEqual(after, historical) || len(f.priorResolutions) != 1 ||
		f.preparations != 1 || f.reservations != 1 || f.executions != 1 || f.successorSamples != 1 ||
		len(f.publications) != 1 || f.pool != "later-pool" || !*f.serving().Accepting {
		t.Fatal("historical success authorized an old CAS or edited a slot still draining")
	}
	f.candidate().InFlight = 0
	f.edge++
	f.poll(errRoutedStatusEvidence)
	if after := f.entry(); after.Phase != settledSuccessor || after.Intent.Pair != historical.PriorResolution.CurrentPair ||
		after.Intent.TargetID != f.candidate().TargetID || after.Intent.Serving.CommandID != "later-pool" ||
		len(f.priorResolutions) != 1 || len(f.publications) != 1 || f.executions != 2 || !*f.serving().Accepting {
		t.Fatal("drained A did not advance under the new fence while the later B publication serves")
	}
}

func TestRoutedSuccessorRetainsHistoricalExpiryAndChecksItsWitness(t *testing.T) {
	f := newPublishingSuccessorFixture(t)
	f.skipPublication = true
	f.lose = "publish-pool"
	f.poll(errTransportLost)
	previous := f.entry()
	f.expiredID, f.expiredAt = previous.Pool.CommandID, f.clock.Add(routeledger.PoolObservationLifetime)
	f.setRevision(4)
	f.restart()
	f.poll(nil)
	historical := f.entry()
	if historical.Phase != historicalSuccessorPool || historical.PriorResolution == nil ||
		historical.PriorResolution.Resolution.State != routeledger.PoolExpiredUnapplied ||
		historical.PriorResolution.Resolution.ExpiredAt != f.expiredAt.Format(ownerTimeLayout) ||
		f.preparations != 1 || f.executions != 1 || len(f.publications) != 1 {
		t.Fatal("the exact prior expiry was not recorded independently of current work")
	}
	installed, _, err := selectRoutedBootstrap(f.live, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	witness := *historical.PriorResolution
	witness.CurrentPair = previous.Intent.Pair
	historical.PriorResolution = &witness
	if historical.valid(installed) {
		t.Fatal("journal accepted historical resolution without an advancing current fence")
	}
}

func TestRoutedSuccessorRejectsInvalidHistoricalPoolReceipt(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*routedPoolResolution)
	}{
		{"different command", func(r *routedPoolResolution) { r.CommandID = "other-command" }},
		{"different intent", func(r *routedPoolResolution) { r.IntentDigest = testWorkloadDigest("c") }},
		{"invalid applied edge", func(r *routedPoolResolution) { r.State, r.EdgeVersion = routeledger.PoolApplied, 1 }},
		{"timestamp on fenced result", func(r *routedPoolResolution) { r.ExpiredAt = time.Now().UTC().Format(ownerTimeLayout) }},
		{"missing expiry", func(r *routedPoolResolution) { r.State = routeledger.PoolExpiredUnapplied }},
		{"unknown state", func(r *routedPoolResolution) { r.State = "unknown" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newPublishingSuccessorFixture(t)
			f.skipPublication = true
			f.lose = "publish-pool"
			f.poll(errTransportLost)
			before := f.entry()
			f.setRevision(4)
			f.changePriorResolution = tt.change
			f.restart()
			f.poll(errOwnerResponse)
			if entry := f.entry(); !reflect.DeepEqual(entry, before) || len(f.priorResolutions) != 1 ||
				f.preparations != 1 || f.reservations != 1 || f.executions != 1 || f.successorSamples != 1 ||
				len(f.publications) != 1 || f.pool != f.priorPool {
				t.Fatal("invalid history response changed durable state or authorized a new effect")
			}
		})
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
	priorResolutions          [][]byte
	changePriorResolution     func(*routedPoolResolution)
	appliedID                 string
	appliedEdge               int64
	expiredID                 string
	expiredAt                 time.Time
}

func newPublishingSuccessorFixture(t *testing.T) *publishingSuccessorFixture {
	t.Helper()
	f := attachPublishingSuccessorFixture(newRoutedSuccessorFixture(t))
	f.setRevision(3)
	f.restart()
	f.poll(nil)
	f.clock = time.Now().UTC().Truncate(time.Millisecond).Add(time.Millisecond)
	if f.entry().Phase != settledSuccessor || f.successorSamples != 0 || f.pool != f.priorPool {
		t.Fatal("publication sampling started before the separate effect settlement")
	}
	return f
}

func attachPublishingSuccessorFixture(staging *routedSuccessorFixture) *publishingSuccessorFixture {
	f := &publishingSuccessorFixture{routedSuccessorFixture: staging, sampleIDs: []string{"b-pod-1", "b-pod-2"}}
	f.enrollment.RoutedBootstrap.Sampler = pinnedPublicationSampler{fixture: f, position: 0}
	f.enrollment.RoutedBootstrap.Successor.Sampler = pinnedPublicationSampler{fixture: f, position: 1}
	f.enrollment.Owners[1].Transport = ordinaryOwnerTransportFunc(f.routeControl)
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

type pinnedPublicationSampler struct {
	fixture  *publishingSuccessorFixture
	position int
}

func (s pinnedPublicationSampler) Sample(_ context.Context, scope routeledger.Scope, target string, request rolloutsampler.Request) (rolloutsampler.Observation, error) {
	f := s.fixture
	f.t.Helper()
	f.assertPriorPool()
	installed, _, err := selectRoutedBootstrap(f.live, f.enrollment)
	entry := f.entry()
	i := entry.Intent
	if err != nil || s.position != f.candidateIndex || scope != installed.scope || target != f.slots[s.position].TargetID ||
		target != i.TargetID || request.Replicas != i.Replicas ||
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
	return rolloutsampler.Observation{SnapshotID: "bound-" + target + "-snapshot-" + strconv.Itoa(f.successorSamples),
		Selection: routeledger.PoolSelection{InstanceIDs: slices.Clone(f.sampleIDs), ObservedAt: f.clock}}, nil
}

func (f *publishingSuccessorFixture) routeControl(ctx context.Context, raw []byte) ([]byte, int, error) {
	f.t.Helper()
	owner := f.owners[1]
	request := f.request(raw, owner)
	if request.Action == "resolve-prior-publish-pool" {
		return f.resolvePriorRoutePublication(raw, request, owner)
	}
	if request.Action != "publish-pool" && request.Action != "resolve-publish-pool" {
		return f.routedSuccessorFixture.routeControl(ctx, raw)
	}
	entry := f.entry()
	pool := entry.Pool
	if entry.Phase != attemptedSuccessorPool || pool == nil || request.Pair == nil || *request.Pair != owner.pair ||
		*request.Pair != entry.Intent.Pair || request.PriorFence != nil || request.ExpectedEdge != pool.ExpectedEdge || request.CommandID != pool.CommandID ||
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
			*f.serving().Accepting, *f.candidate().Accepting = false, true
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

func (f *publishingSuccessorFixture) resolvePriorRoutePublication(raw []byte, request ownerRequest, owner *fakeOwner) ([]byte, int, error) {
	f.t.Helper()
	entry := f.entry()
	installed, _, err := selectRoutedBootstrap(f.live, f.enrollment)
	if err != nil || entry.Phase != attemptedSuccessorPool || entry.Pool == nil || !owner.pair.advances(entry.Intent.Pair) {
		f.t.Fatal("queried history without a frozen prior attempt and current later fence")
	}
	pool := entry.Pool
	at, _ := parseOwnerTime(pool.ObservedAt)
	prior := entry.Intent.Pair
	fence := routeledger.Fence{Generation: prior.Generation, Revision: prior.Revision,
		TargetsDigest: prior.Digest, ControllerID: owner.scope.ControllerID}
	digest, err := routeledger.VerifiedPoolIntentDigest(installed.scope, fence, routeledger.VerifiedPoolCommand{
		CommandID: pool.CommandID, ExpectedEdgeVersion: pool.ExpectedEdge,
		Selection: routeledger.PoolSelection{ObservedAt: at, InstanceIDs: pool.InstanceIDs},
	})
	want := f.request(f.publications[len(f.publications)-1], owner)
	want.Action, want.Pair, want.IntentDigest = "resolve-prior-publish-pool", &owner.pair, digest
	want.PriorFence = &routedPriorPoolFence{Pair: prior, ControllerID: owner.scope.ControllerID}
	if err != nil || !reflect.DeepEqual(request, want) {
		f.t.Fatalf("history request did not carry the exact prior command reauthorized under the current fence: %+v", request)
	}
	f.priorResolutions = append(f.priorResolutions, bytes.Clone(raw))
	reply := routedPoolResolution{State: routeledger.PoolFencedUnapplied, CommandID: pool.CommandID, IntentDigest: digest}
	if f.appliedID == pool.CommandID {
		reply.State, reply.EdgeVersion = routeledger.PoolApplied, f.appliedEdge
	} else if f.expiredID == pool.CommandID {
		reply.State, reply.ExpiredAt = routeledger.PoolExpiredUnapplied, f.expiredAt.Format(ownerTimeLayout)
	}
	if f.changePriorResolution != nil {
		f.changePriorResolution(&reply)
	}
	if f.lost(request.Action) {
		return nil, 0, errTransportLost
	}
	response, err := ownercontrol.Wrap(owner.scope, map[string]any{"version": 1, "action": request.Action, "resolution": reply})
	return response, http.StatusOK, err
}
