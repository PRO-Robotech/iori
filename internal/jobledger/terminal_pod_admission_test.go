// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobledger

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestOwnerSettlesOnlyTheRegisteredTerminalPod(t *testing.T) {
	const activation = "c6532a05-ea67-4faa-857d-a6d6eba30f17"
	const podUID = "b6c3fe08-97b2-458a-971b-9b15d038fbe3"
	for _, tc := range []struct {
		name   string
		change func(*terminalAdmissionFixture)
		want   error
	}{
		{name: "one exact Pod"},
		{name: "unresolved second admission", want: ErrUnavailable, change: func(f *terminalAdmissionFixture) {
			another := f.candidates[0]
			another.PodUID = "9be52074-837c-418c-94be-11863d79ec49"
			f.candidates = append(f.candidates, another)
		}},
		{name: "no recorded admission", want: ErrUnavailable, change: func(f *terminalAdmissionFixture) {
			f.candidates = nil
		}},
		{name: "different retained Pod", want: ErrUnavailable, change: func(f *terminalAdmissionFixture) {
			f.inventory.Pods[0].UID = "9be52074-837c-418c-94be-11863d79ec49"
		}},
		{name: "persisted shape differs", want: ErrUnavailable, change: func(f *terminalAdmissionFixture) {
			f.podErr = kubeobserve.ErrPodShapeMismatch
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner, journal, backend, gate, key := newJobFixture(t)
			entry, err := owner.Start(t.Context(), gate, key, fixtureDefinition)
			if err != nil {
				t.Fatal(err)
			}
			pod := kubeobserve.Pod{Name: "run-pod", Namespace: entry.Ticket.Slot.Namespace, UID: podUID,
				ResourceVersion: "25", Phase: kubeobserve.PodSucceeded}
			fixture := &terminalAdmissionFixture{terminalFixture: newTerminalFixture(journal, entry),
				candidates: []PodAttemptCandidate{{PodUID: podUID, PodName: pod.Name, ShapeDigest: fixtureDefinition,
					AdmissionUID: "975bfc3e-98a2-415e-853d-cc00a6034da2", CreatorName: "job-controller", CreatorUID: "controller-uid"}},
				inventory: kubeobserve.Snapshot{ResourceVersion: "26", Pods: []kubeobserve.Pod{pod}}}
			if tc.change != nil {
				tc.change(fixture)
			}
			owner.journal = fixture
			owner, err = owner.WithTerminal(fixture, fixture)
			if err != nil {
				t.Fatal(err)
			}
			owner, err = owner.WithTerminalPodAdmission(fixture, activation, fixtureDefinition)
			if err != nil {
				t.Fatal(err)
			}
			outcome, err := owner.Settle(t.Context(), gate, key)
			if !errors.Is(err, tc.want) || fixture.closures != 1 {
				t.Fatalf("settle = %+v, %v; cuts %d", outcome, err, fixture.closures)
			}
			if tc.want != nil {
				if fixture.writes != 0 || fixture.record != nil {
					t.Fatal("incomplete Pod evidence produced a durable outcome")
				}
				return
			}
			wantPod := kubeobserve.RegisteredTerminalJobPodQuery{JobName: entry.Ticket.Slot.Name,
				JobUID: kubeobserve.UID(entry.Object.UID), PodName: pod.Name, PodUID: pod.UID,
				ResourceVersion: pod.ResourceVersion, ServiceAccountName: entry.Ticket.Scope.Address.ApplicationID,
				FinalCreateDigest: fixtureDefinition, Phase: pod.Phase}
			if fixture.pod != wantPod || outcome.JobUID != entry.Object.UID || fixture.reads != 3 || fixture.writes != 1 {
				t.Fatalf("outcome or exact Pod proof mismatch: %+v, %+v; reads %d writes %d", outcome, fixture.pod, fixture.reads, fixture.writes)
			}
			replay, err := owner.Settle(t.Context(), gate, key)
			if err != nil || replay.Ticket != outcome.Ticket || !replay.Outcome.equal(outcome.Outcome) ||
				fixture.closures != 1 || fixture.reads != 3 || fixture.writes != 1 || backend.starts.Load() != 1 {
				t.Fatalf("replayed Job changed the original outcome: %+v, %v", replay, err)
			}
		})
	}
}

type terminalAdmissionFixture struct {
	*terminalFixture
	candidates []PodAttemptCandidate
	inventory  kubeobserve.Snapshot
	pod        kubeobserve.RegisteredTerminalJobPodQuery
	podErr     error
	closures   int
}

func (f *terminalAdmissionFixture) ClosePodAdmission(_ context.Context, gate Gate, job PodAdmissionJob) (PodAdmissionCut, error) {
	f.closures++
	if gate != f.gate || job.Ticket != f.entry.Ticket || job.JobUID != f.entry.Object.UID {
		return PodAdmissionCut{}, ErrStale
	}
	now := time.Now().UTC()
	return PodAdmissionCut{Job: job, PreregisteredAt: now.Add(-time.Minute), ClosedAt: now, Candidates: f.candidates}, nil
}

func (f *terminalAdmissionFixture) ListJobPods(_ context.Context, name string, uid kubeobserve.UID) (kubeobserve.Snapshot, error) {
	if name != f.entry.Ticket.Slot.Name || string(uid) != f.entry.Object.UID {
		return kubeobserve.Snapshot{}, ErrInvalid
	}
	return f.inventory, nil
}

func (f *terminalAdmissionFixture) VerifyRegisteredTerminalJobPod(_ context.Context, pod kubeobserve.RegisteredTerminalJobPodQuery) error {
	f.pod = pod
	return f.podErr
}
