// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package statusevidence

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type suspensionTestAuthority struct {
	statusAuthorityFunc
	verify func(CurrentSuspension) error
}

func (a suspensionTestAuthority) VerifyCurrentSuspension(_ context.Context, q CurrentSuspension) error {
	return a.verify(q)
}

func TestSuspensionObservationRequiresIndependentCurrentDrain(t *testing.T) {
	digest := "sha256:" + strings.Repeat("1", 64)
	now := time.Now().UTC().Truncate(time.Millisecond)
	for _, tc := range []struct {
		name, state    string
		liveErr        error
		suspended      bool
		observationAge time.Duration
		desired        int64
		wantVerify     bool
		accepted       bool
	}{
		{name: "verified", state: "suspended", suspended: true, desired: 3, wantVerify: true, accepted: true},
		{name: "draining", state: "pending", suspended: true, desired: 3, accepted: true},
		{name: "live Pods remain", state: "suspended", suspended: true, desired: 3, wantVerify: true, liveErr: ErrCurrentWorkloadMismatch},
		{name: "old report", state: "suspended", suspended: true, desired: 3, observationAge: SuspensionObservationWindow},
		{name: "superseded", state: "suspended", suspended: true, desired: 4},
		{name: "forged running claim", state: "ready", suspended: true, desired: 3},
		{name: "forged suspension claim", state: "suspended", desired: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := &ioriv1.SpecSnapshot{Revision: 3, Spec: &ioriv1.ApplicationSpec{Components: []*ioriv1.ComponentSpec{{
				ComponentId: "worker", Kind: "worker", Image: "registry.example/app@" + digest,
				Replicas: proto.Int32(3), Suspended: tc.suspended,
			}}}, ComponentFingerprints: []*ioriv1.ComponentFingerprint{{ComponentId: "worker", Fingerprint: digest}}}
			report := &ioriv1.StatusReport{AssignmentGeneration: 1, SpecRevision: 3, Sequence: 1,
				ObservedAt: timestamppb.New(now.Add(-tc.observationAge)),
				Components: []*ioriv1.ComponentObservation{{ComponentId: "worker", Kind: "worker", State: tc.state}}}
			called := false
			authority := suspensionTestAuthority{verify: func(q CurrentSuspension) error {
				called = true
				if q.Scope.SpecRevision != 3 || q.Scope.AssignmentGeneration != 1 || q.ComponentID != "worker" ||
					!q.ObservedAt.Equal(report.GetObservedAt().AsTime()) {
					t.Errorf("drain proof queried for a different revision or component: %+v", q)
				}
				return tc.liveErr
			}}
			result, err := Evaluate(t.Context(), authority, Query{Spec: snapshot, DesiredRevision: tc.desired, Now: now, InitialWorkloadPlacement: true}, report)
			if (err == nil) != tc.accepted || called != tc.wantVerify {
				t.Fatalf("accepted=%t verified=%t err=%v", err == nil, called, err)
			}
			if tc.accepted && (result.Complete || result.Terminal || len(result.Observation.GetReadyComponents()) != 0 ||
				result.Observation.GetComponents()[0].GetState() != tc.state) {
				t.Fatalf("suspension became Ready or lost its state: %+v", result)
			}
		})
	}
}
