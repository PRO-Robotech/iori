// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func localObservationFixture() (localWorkloadProfile, genesisConfig) {
	p := localWorkloadProfile{Version: 1, InstallationID: "iori-mvp", ClusterID: "kind-cluster", NodeName: "iori-control-plane",
		SystemAccountID: "acc00000000000000001", TargetID: "workloads", ControllerID: "installation-controller"}
	return p, genesisConfig{LocalWorkload: true, InstallationID: p.InstallationID,
		NodeName: p.NodeName, OwnerWorkload: kubeobserve.KindWALGenesisProxy}
}

func TestLocalWorkloadProfilePinsGenesisAndListener(t *testing.T) {
	p, g := localObservationFixture()
	cfg := deploymentReadbackConfiguration{InstallationID: p.InstallationID, TargetID: p.TargetID,
		Fence: &deploymentFenceReadback{ControllerID: p.ControllerID, Install: installationFenceReadback{
			ClusterID: p.ClusterID, SystemAccountID: p.SystemAccountID}},
		ControllerObservations: &workloadObservationEndpoint{LocalController: true, NodeName: p.NodeName}}
	scope, err := cfg.observationScope()
	if err != nil || scope != p.scope() || !p.valid(g) || scope.valid() {
		t.Fatalf("unexpected local placement: %v", err)
	}
	if got, err := cfg.bindWorkloadObservations(t.Context(), true); got != nil || !errors.Is(err, workloadfence.ErrInvalid) {
		t.Fatal("standalone fence attempted to own the proxy's local socket")
	}
	for _, tc := range []struct {
		name   string
		change func(*localWorkloadProfile, *genesisConfig)
	}{
		{"disabled", func(_ *localWorkloadProfile, g *genesisConfig) { g.LocalWorkload = false }},
		{"assignment", func(_ *localWorkloadProfile, g *genesisConfig) { g.AssignmentController = true }},
		{"non proxy", func(_ *localWorkloadProfile, g *genesisConfig) { g.OwnerWorkload = "" }},
		{"other installation", func(p *localWorkloadProfile, _ *genesisConfig) { p.InstallationID = "second" }},
		{"other node", func(p *localWorkloadProfile, _ *genesisConfig) { p.NodeName = "other-control-plane" }},
		{"bad account", func(p *localWorkloadProfile, _ *genesisConfig) { p.SystemAccountID = "system" }},
		{"missing controller", func(p *localWorkloadProfile, _ *genesisConfig) { p.ControllerID = "" }},
		{"unbound collection", func(p *localWorkloadProfile, _ *genesisConfig) { p.Collection = true }},
		{"unbound review", func(p *localWorkloadProfile, _ *genesisConfig) {
			p.TokenReview = &localTokenReviewProfile{
				Issuer: "https://kube.example", KanameIssuer: "https://kaname.example", SubjectTokenAudience: "iori"}
		}},
		{"missing issuer", func(p *localWorkloadProfile, _ *genesisConfig) {
			p.Guard = true
			p.TokenReview = &localTokenReviewProfile{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile, genesis := p, g
			tc.change(&profile, &genesis)
			if profile.valid(genesis) {
				t.Fatal("accepted mismatched workload placement")
			}
		})
	}
	for _, change := range []func(*workloadObservationEndpoint){
		func(e *workloadObservationEndpoint) { e.Owner.Origin = cnpgKindWriterFenceOrigin },
		func(e *workloadObservationEndpoint) { e.Owner.TLS.CAFile = "/run/ca.crt" },
		func(e *workloadObservationEndpoint) { e.JobTargetID = "native-jobs" },
		func(e *workloadObservationEndpoint) { e.LocalController = false },
	} {
		other := cfg
		e := *cfg.ControllerObservations
		change(&e)
		other.ControllerObservations = &e
		if _, err := other.observationScope(); !errors.Is(err, workloadfence.ErrInvalid) {
			t.Fatal("accepted ambiguous local controller")
		}
	}
}

func TestLocalWorkloadControllerRestrictsOperations(t *testing.T) {
	p, _ := localObservationFixture()
	q := workloadFactFixture()
	q.Scope = p.scope()
	r := &workloadFactReconciler{scope: q.Scope}
	var calls int
	r.physical = func(context.Context, workloadfence.Key, workloadfence.Object) (workloadfence.ObjectState, error) {
		calls++
		return workloadfence.ObjectState{}, nil
	}
	handler := p.handler(r)
	deny := func(body []byte, confirm controlpull.Confirm) {
		t.Helper()
		if got, err := handler(t.Context(), body, confirm); !errors.Is(err, workloadfence.ErrDenied) || len(got) != 0 || calls != 0 {
			t.Fatalf("unexpected reply or backend call: %v, calls %d", err, calls)
		}
	}
	packet := func(q workloadFactRequest) []byte {
		raw, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	deny(packet(q), func(context.Context, string, [32]byte) (string, time.Time, time.Time, error) {
		t.Fatal("unexpected callback")
		return "", time.Time{}, time.Time{}, nil
	})
	deny(append(packet(q), '\n'), nil)
	deny([]byte(`{"Version":1,"Token":"not-accepted"}`), nil)
	deny(make([]byte, workloadFactLimit+1), nil)
	for _, change := range []func(*workloadFactRequest){
		func(q *workloadFactRequest) { q.Scope.Local = false },
		func(q *workloadFactRequest) { q.Scope.Cluster = "other-cluster" },
		func(q *workloadFactRequest) { q.Scope.Node = "other-control-plane" },
		func(q *workloadFactRequest) { q.Scope.Controller = "other-controller" },
		func(q *workloadFactRequest) { q.Scope.SystemAccount = "acc00000000000000002" },
		func(q *workloadFactRequest) { q.ExpiresAt = time.Now().UTC() },
		func(q *workloadFactRequest) { q.Nonce = "wrong" },
		func(q *workloadFactRequest) { q.Scope = workloadFactFixture().Scope },
	} {
		wrong := q
		change(&wrong)
		deny(packet(wrong), nil)
	}
	readers := []workloadFactRequest{
		{Pod: &workloadPodRequest{}},
		{Collection: &workloadCollectionRequest{ServiceAccountUID: "sa", MaterialDigest: "sha256:" + strings.Repeat("a", 64)}},
		{Collection: &workloadCollectionRequest{ServiceAccountUID: "sa", Candidates: true}},
		{Collection: &workloadCollectionRequest{Watch: &workloadContinuityQuery{}}},
		{Collection: &workloadCollectionRequest{Drain: &workloadDrainQuery{}}},
		{Collection: &workloadCollectionRequest{Observe: &workloadCohortQuery{}}},
	}
	guard, sampler := p, p
	guard.Guard = true
	sampler.Guard, sampler.Collection = true, true
	for i, request := range readers {
		if p.permits(request) || guard.permits(request) != (i < 2) || !sampler.permits(request) {
			t.Fatalf("unexpected permission for operation %d", i)
		}
		// Empty Pod and observation approvals cannot be serialized by the
		// renderer. Check their invalid wire forms at the decoder boundary.
		switch {
		case request.Pod != nil:
			deny([]byte(`{"Pod":{}}`), nil)
		case request.Collection.Observe != nil:
			deny([]byte(`{"Collection":{"Observe":{}}}`), nil)
		default:
			deny(packet(request), nil)
		}
	}
}

func TestLocalWorkloadControllerExchangesLiveFacts(t *testing.T) {
	p, _ := localObservationFixture()
	q := workloadFactFixture()
	q.Scope = p.scope()
	key, object := q.objects()
	dir, err := os.MkdirTemp("", "iori-local-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "workload", "api.sock")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c, err := openLocalWorkloadObservations(ctx, path, p.scope(), 2*time.Second)
	if err != nil || c == nil || !c.local || c.exchangeLogin != nil {
		t.Fatalf("unexpected local controller client: %v", err)
	}
	if _, err := openLocalWorkloadObservations(ctx, path, p.scope(), 2*time.Second); err == nil {
		t.Fatal("accepted a second API on the same controller socket")
	}
	assertUnavailable := func() {
		t.Helper()
		read, stop := context.WithTimeout(ctx, 40*time.Millisecond)
		defer stop()
		if state, err := c.physical(read, key, object); !errors.Is(err, workloadfence.ErrUnavailable) || state != (workloadfence.ObjectState{}) {
			t.Fatalf("read without controller: %v", err)
		}
	}
	assertUnavailable()
	var calls atomic.Int32
	r := &workloadFactReconciler{scope: p.scope(), physical: func(_ context.Context, k workloadfence.Key, o workloadfence.Object) (workloadfence.ObjectState, error) {
		if k != key || o != object {
			return workloadfence.ObjectState{}, workloadfence.ErrDenied
		}
		switch calls.Add(1) {
		case 2:
			return workloadfence.ObjectState{}, workloadfence.ErrDenied
		case 3:
			o.UID = "replaced"
		}
		return workloadfence.ObjectState{Object: o, ResourceVersion: "48", Gate: "open", Command: "none", ServiceAccountUID: "sa-a"}, nil
	}}
	worker, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- controlpull.Run(worker, path, 2, p.handler(r)) }()
	for i, want := range []bool{true, false, false, true} {
		state, err := c.physical(ctx, key, object)
		if want && (err != nil || state.Object != object || state.ServiceAccountUID != "sa-a") || !want && (!errors.Is(err, workloadfence.ErrUnavailable) || state != (workloadfence.ObjectState{})) {
			t.Fatalf("read %d: %v, want success %t", i, err, want)
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("expected exactly one controller read per request, got %d", calls.Load())
	}
	stop()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("worker shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not stop")
	}
	assertUnavailable()
	cancel()
}
