// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walgenesis

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestDurableGenesisConsumptionChecksSameSenderAndCommittedFlush(t *testing.T) {
	now := time.Now().UTC()
	claim := testKindAttestation(now)
	primary := store.Primary{
		NodeName: claim.Topology.ClusterName, SystemIdentifier: claim.Marker.SystemIdentifier, Timeline: initialTimeline,
		ServerAddress: claim.Topology.Primary.PodIP.String(), SynchronousStandbyNames: `FIRST 1 ("iori-postgres-2")`,
		FSYNC: true, FullPageWrites: true,
	}
	candidate := walauthority.Admission{
		InstallationID: claim.Record.InstallationID, Profile: walauthority.ProfileKindSingleNode, Generation: 1, Active: true,
		Primary: primary, PrimaryPeerIdentity: claim.Topology.Primary.PeerIdentity,
		Standby: walauthority.StandbyAdmission{
			ApplicationName: claim.Topology.Standby.PodName, Channel: claim.Slot, PeerIdentity: claim.Topology.Standby.PeerIdentity,
		},
	}
	initial := kubeobserve.ClosedWALBootstrap{
		Namespace: claim.Record.Namespace, Name: claim.Record.Name, InstallationID: claim.Record.InstallationID, UID: claim.Record.UID,
		Profile: candidate.Profile, ResourceVersion: kubeobserve.ResourceVersion(claim.Record.ResourceVersion), Generation: "0",
	}
	lineage := LineageRead{
		State: LineageState{
			Topology: claim.Topology, PrimaryStorage: claim.PrimaryStorage, StandbyStorage: claim.StandbyStorage,
			PrimaryMarker: claim.Marker, StandbyMarker: claim.Marker, PrimaryIntake: IntakeUnspent, StandbyIntake: IntakeUnspent,
			BootstrapMethod: "initdb", WriterFenceSHA256: claim.IntakeReceipts.WriterFenceSHA256, Primary: primary,
		},
		InsertLSN: "1/BDC",
	}
	before := walauthority.StreamObservation{
		ObservedAt: now, Generation: 1, Primary: primary, PrimaryPeerIdentity: candidate.PrimaryPeerIdentity,
		StandbyPeerIdentity: candidate.Standby.PeerIdentity, ApplicationName: candidate.Standby.ApplicationName, Channel: candidate.Standby.Channel,
		SystemIdentifier: claim.Marker.SystemIdentifier, Timeline: initialTimeline, FlushLSN: "1/BE0",
		SenderPID: 105, SenderStartedAt: now.Add(-time.Second),
	}
	proof := Verified{claim: claim, sender: before, plan: PublicationPlan{
		Profile: claim.Profile, Record: claim.Record, Candidate: candidate, Nonce: claim.Marker.Nonce,
		FlushLSN: before.FlushLSN, ObservedAt: now, ExpiresAt: claim.ExpiresAt,
	}}
	spent := IntakeRead{Marker: claim.Marker, State: IntakeSpent, ServerAddress: primary.ServerAddress, FlushLSN: "1/C20"}
	last := before
	last.FlushLSN = "1/C21"
	spentLineage := lineage
	spentLineage.State.PrimaryIntake, spentLineage.State.StandbyIntake = IntakeSpent, IntakeSpent
	spentLineage.InsertLSN = "1/C22"

	type inputs struct {
		closedAtSpend, closedAfter  kubeobserve.ClosedWALBootstrap
		lineageBefore, lineageAfter LineageRead
		streams                     []walauthority.StreamObservation
		spend                       IntakeRead
		spendErr                    error
	}
	for _, test := range []struct {
		name   string
		change func(*inputs)
		spends int
		want   error
	}{
		{name: "confirmed durable", spends: 1},
		{name: "wait for exact remote flush", spends: 1, change: func(i *inputs) {
			lag := i.streams[1]
			lag.FlushLSN = "1/C1F"
			i.streams = []walauthority.StreamObservation{i.streams[0], lag, i.streams[1]}
		}},
		{name: "closed revision changed before consume", want: ErrUnproven, change: func(i *inputs) { i.closedAtSpend.ResourceVersion = "other" }},
		{name: "lineage already spent", want: ErrUnproven, change: func(i *inputs) { i.lineageBefore.State.StandbyIntake = IntakeSpent }},
		{name: "initial sender replaced", want: ErrUnproven, change: func(i *inputs) { i.streams[0].SenderPID++ }},
		{name: "commit reply lost", spends: 1, want: ErrConsumptionUnconfirmed, change: func(i *inputs) { i.spendErr = context.DeadlineExceeded }},
		{name: "pre-commit flush misreported as post-commit", spends: 1, want: ErrConsumptionUnconfirmed, change: func(i *inputs) { i.spend.FlushLSN = before.FlushLSN }},
		{name: "sender changed after commit", spends: 1, want: ErrConsumptionUnconfirmed, change: func(i *inputs) { i.streams[1].SenderStartedAt = now }},
		{name: "standby marker unspent", spends: 1, want: ErrConsumptionUnconfirmed, change: func(i *inputs) { i.lineageAfter.State.StandbyIntake = IntakeUnspent }},
		{name: "closed revision changed after consume", spends: 1, want: ErrConsumptionUnconfirmed, change: func(i *inputs) { i.closedAfter.ResourceVersion = "other" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			i := inputs{initial, initial, lineage, spentLineage, []walauthority.StreamObservation{before, last}, spent, nil}
			if test.change != nil {
				test.change(&i)
			}
			var order []string
			var records, lineages, observations, spends int
			readers := consumptionReaders{
				liveReaders: liveReaders{
					now: func() time.Time { return now },
					closed: func(context.Context) (kubeobserve.ClosedWALBootstrap, error) {
						order = append(order, "closed")
						records++
						switch records {
						case 1:
							return initial, nil
						case 2:
							return i.closedAtSpend, nil
						default:
							return i.closedAfter, nil
						}
					},
					lineage: lineageFunc(func(context.Context, walauthority.CNPGTopology) (LineageRead, error) {
						order = append(order, "lineage")
						lineages++
						if lineages == 1 {
							return i.lineageBefore, nil
						}
						return i.lineageAfter, nil
					}),
					streams: streamFunc(func(_ context.Context, got walauthority.Admission) ([]walauthority.StreamObservation, error) {
						order = append(order, "stream")
						if got != candidate || observations >= len(i.streams) {
							t.Fatalf("unexpected stream request %+v at %d", got, observations)
						}
						sample := i.streams[observations]
						observations++
						return []walauthority.StreamObservation{sample}, nil
					}),
				},
				spend: func(_ context.Context, sample walauthority.StreamObservation) (IntakeRead, error) {
					order = append(order, "consume")
					spends++
					if sample != before {
						t.Fatalf("consume received a different sender: %+v", sample)
					}
					return i.spend, i.spendErr
				},
			}
			result, err := readers.consume(t.Context(), proof)
			if !errors.Is(err, test.want) || spends != test.spends {
				t.Fatalf("consume returned %+v and %v after %d writes, order %v", result, err, spends, order)
			}
			if err != nil {
				if result != (Consumed{}) {
					t.Fatal("failed consumption returned a candidate")
				}
				if test.name == "commit reply lost" && !slices.Equal(order, []string{"closed", "lineage", "stream", "closed", "consume"}) {
					t.Fatalf("continued after ambiguous commit: %v", order)
				}
				return
			}
			plan, err := result.PlanFor(ProfileKindSingleNode, initial)
			if err != nil || plan.PostCommitFlushLSN != i.spend.FlushLSN || plan.FlushLSN != last.FlushLSN || plan.Candidate.Standby.Remote {
				t.Fatalf("consumption plan = %+v, error = %v", plan, err)
			}
			if _, err := result.PlanFor(ProfileProduction, initial); !errors.Is(err, ErrUnproven) {
				t.Fatalf("production accepted Kind consumption: %v", err)
			}
		})
	}
}
