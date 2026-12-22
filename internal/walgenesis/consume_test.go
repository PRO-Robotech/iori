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
	receipt, err := consumptionReceipt(claim, before)
	if err != nil {
		t.Fatal(err)
	}
	spent := IntakeRead{Marker: claim.Marker, State: IntakeSpent, ConsumeReceipt: receipt, ServerAddress: primary.ServerAddress, FlushLSN: "1/C20"}
	last := before
	last.FlushLSN = "1/C21"
	spentLineage := lineage
	spentLineage.State.PrimaryIntake, spentLineage.State.StandbyIntake = IntakeSpent, IntakeSpent
	spentLineage.State.PrimaryReceipt, spentLineage.State.StandbyReceipt = receipt, receipt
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
		{name: "unspent with existing receipt", want: ErrUnproven, change: func(i *inputs) { i.lineageBefore.State.PrimaryReceipt = receipt }},
		{name: "initial sender replaced", want: ErrUnproven, change: func(i *inputs) { i.streams[0].SenderPID++ }},
		{name: "commit reply lost", spends: 1, want: ErrConsumptionUnconfirmed, change: func(i *inputs) { i.spendErr = context.DeadlineExceeded }},
		{name: "spent without receipt", spends: 1, want: ErrConsumptionUnconfirmed, change: func(i *inputs) { i.spend.ConsumeReceipt = "" }},
		{name: "different primary receipt", spends: 1, want: ErrConsumptionUnconfirmed, change: func(i *inputs) {
			i.lineageAfter.State.PrimaryReceipt = "different"
		}},
		{name: "different standby receipt", spends: 1, want: ErrConsumptionUnconfirmed, change: func(i *inputs) {
			i.lineageAfter.State.StandbyReceipt = "different"
		}},
		{name: "legacy spent peers without receipt", spends: 1, want: ErrConsumptionUnconfirmed, change: func(i *inputs) {
			i.lineageAfter.State.PrimaryReceipt, i.lineageAfter.State.StandbyReceipt = "", ""
		}},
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
				advance: func(_ context.Context, sample walauthority.StreamObservation, supplied string, arm bool) (IntakeRead, error) {
					order = append(order, "consume")
					spends++
					if sample != before || supplied != receipt || arm {
						t.Fatal("consume did not receive the exact sender and local receipt")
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
			if result.boundary != i.spend.FlushLSN || result.confirmed.FlushLSN != last.FlushLSN || result.receipt != receipt || result.armed {
				t.Fatal("durable spend did not retain the exact unarmed receipt and WAL boundary")
			}
			if _, err := result.PlanFor(ProfileKindSingleNode, initial); !errors.Is(err, ErrUnproven) {
				t.Fatalf("an unclaimed Kind spend yielded a plan: %v", err)
			}
			if _, err := result.PlanFor(ProfileProduction, initial); !errors.Is(err, ErrUnproven) {
				t.Fatalf("production accepted Kind consumption: %v", err)
			}
		})
	}
}

func TestKindGenesisRecoveryConfirmsOriginalSpendAndClaimsPublicationOnce(t *testing.T) {
	now := time.Now().UTC()
	claim := testKindAttestation(now)
	initial := kubeobserve.ClosedWALBootstrap{
		Namespace: claim.Record.Namespace, Name: claim.Record.Name, InstallationID: claim.Record.InstallationID, UID: claim.Record.UID,
		Profile: walauthority.ProfileKindSingleNode, ResourceVersion: kubeobserve.ResourceVersion(claim.Record.ResourceVersion), Generation: "0",
	}
	primary := store.Primary{
		NodeName: claim.Topology.ClusterName, SystemIdentifier: claim.Marker.SystemIdentifier, Timeline: initialTimeline,
		ServerAddress: claim.Topology.Primary.PodIP.String(), SynchronousStandbyNames: `FIRST 1 ("iori-postgres-2")`,
		FSYNC: true, FullPageWrites: true,
	}
	sender := walauthority.StreamObservation{
		ObservedAt: now, Generation: 1, Primary: primary, PrimaryPeerIdentity: claim.Topology.Primary.PeerIdentity,
		StandbyPeerIdentity: claim.Topology.Standby.PeerIdentity, ApplicationName: claim.Topology.Standby.PodName, Channel: claim.Slot,
		SystemIdentifier: claim.Marker.SystemIdentifier, Timeline: initialTimeline, FlushLSN: "1/C25",
		SenderPID: 105, SenderStartedAt: now.Add(-time.Second),
	}
	receipt, err := consumptionReceipt(claim, sender)
	if err != nil {
		t.Fatal(err)
	}
	committed := LineageRead{
		State: LineageState{
			Topology: claim.Topology, PrimaryStorage: claim.PrimaryStorage, StandbyStorage: claim.StandbyStorage,
			PrimaryMarker: claim.Marker, StandbyMarker: claim.Marker, PrimaryIntake: IntakeSpent, StandbyIntake: IntakeSpent,
			PrimaryReceipt: receipt, StandbyReceipt: receipt, BootstrapMethod: "initdb",
			WriterFenceSHA256: claim.IntakeReceipts.WriterFenceSHA256, Primary: primary,
		},
		InsertLSN: "1/C20",
	}
	for _, tc := range []struct {
		name string
		edit func(*kubeobserve.ClosedWALBootstrap, *LineageRead, *walauthority.StreamObservation)
	}{
		{"unacknowledged spend", nil},
		{"already claimed", func(_ *kubeobserve.ClosedWALBootstrap, row *LineageRead, _ *walauthority.StreamObservation) {
			row.State.PrimaryPublicationStarted, row.State.StandbyPublicationStarted = true, true
		}},
		{"legacy spent bit", func(_ *kubeobserve.ClosedWALBootstrap, row *LineageRead, _ *walauthority.StreamObservation) {
			row.State.PrimaryReceipt, row.State.StandbyReceipt = "", ""
		}},
		{"standby has not replayed it", func(_ *kubeobserve.ClosedWALBootstrap, row *LineageRead, _ *walauthority.StreamObservation) {
			row.State.StandbyIntake, row.State.StandbyReceipt = IntakeUnspent, ""
		}},
		{"different closed revision", func(record *kubeobserve.ClosedWALBootstrap, _ *LineageRead, _ *walauthority.StreamObservation) {
			record.ResourceVersion = "changed"
		}},
		{"copied intake on another standby volume", func(_ *kubeobserve.ClosedWALBootstrap, row *LineageRead, _ *walauthority.StreamObservation) {
			row.State.StandbyStorage.VolumeUID = "bb4a23c5-cb33-48b2-be51-d28420b8cc4c"
		}},
		{"sender restarted", func(_ *kubeobserve.ClosedWALBootstrap, _ *LineageRead, sender *walauthority.StreamObservation) {
			sender.SenderStartedAt = now
		}},
		{"standby flush fell behind committed observation", func(_ *kubeobserve.ClosedWALBootstrap, _ *LineageRead, sender *walauthority.StreamObservation) {
			sender.FlushLSN = "1/C1F"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			closed, current, stream := initial, committed, sender
			if tc.edit != nil {
				tc.edit(&closed, &current, &stream)
			}
			reads := liveReaders{
				now:     func() time.Time { return now },
				closed:  func(context.Context) (kubeobserve.ClosedWALBootstrap, error) { return closed, nil },
				lineage: lineageFunc(func(context.Context, walauthority.CNPGTopology) (LineageRead, error) { return current, nil }),
				streams: streamFunc(func(context.Context, walauthority.Admission) ([]walauthority.StreamObservation, error) {
					return []walauthority.StreamObservation{stream}, nil
				}),
			}
			checked, err := reads.verify(t.Context(), claim, IntakeSpent)
			if tc.edit != nil {
				if !errors.Is(err, ErrUnproven) || checked.proof != (Verified{}) {
					t.Fatalf("recovered an unproven spend: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			consumed := Consumed{verified: checked.proof, boundary: checked.intake.InsertLSN,
				confirmed: checked.proof.sender, receipt: checked.intake.State.PrimaryReceipt}
			if _, err := consumed.PlanFor(ProfileKindSingleNode, initial); !errors.Is(err, ErrUnproven) {
				t.Fatalf("recovered spend without publication claim = %v", err)
			}
			var claims int
			operations := consumptionReaders{
				liveReaders: reads,
				advance: func(_ context.Context, got walauthority.StreamObservation, digest string, arm bool) (IntakeRead, error) {
					claims++
					if !arm || got != sender || digest != receipt {
						t.Fatal("recovery retried the spend or armed a different receipt")
					}
					current.State.PrimaryPublicationStarted, current.State.StandbyPublicationStarted = true, true
					current.InsertLSN, stream.FlushLSN = "1/C31", "1/C30"
					return IntakeRead{Marker: claim.Marker, State: IntakeSpent, ConsumeReceipt: digest, PublicationStarted: true,
						ServerAddress: primary.ServerAddress, FlushLSN: "1/C30"}, nil
				},
			}
			armed, err := operations.arm(t.Context(), consumed)
			if err != nil || claims != 1 {
				t.Fatalf("publication claim count %d, error %v", claims, err)
			}
			if plan, err := armed.PlanFor(ProfileKindSingleNode, initial); err != nil || plan.PostCommitFlushLSN != "1/C30" {
				t.Fatalf("claimed publication plan = %+v, %v", plan, err)
			}
			if _, err := operations.arm(t.Context(), consumed); !errors.Is(err, ErrUnproven) || claims != 1 {
				t.Fatalf("second publication claim count %d, error %v", claims, err)
			}
			if _, err := reads.verify(t.Context(), claim, IntakeSpent); !errors.Is(err, ErrUnproven) {
				t.Fatalf("recovery followed a previous publication claim: %v", err)
			}
		})
	}
}

func TestGenesisConsumptionReceiptBindsStablePhysicalEvidence(t *testing.T) {
	now := time.Now().UTC()
	claim := testKindAttestation(now)
	sender := walauthority.StreamObservation{SenderPID: 105, SenderStartedAt: now.Add(-time.Second), FlushLSN: "1/BE0", ObservedAt: now}
	want, err := consumptionReceipt(claim, sender)
	if err != nil || !hexProof(want) {
		t.Fatalf("spend receipt was not constructed: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Attestation, *walauthority.StreamObservation)
	}{
		{"admission UID", func(a *Attestation, _ *walauthority.StreamObservation) { a.Record.UID = a.Topology.ClusterUID }},
		{"admission revision", func(a *Attestation, _ *walauthority.StreamObservation) { a.Record.ResourceVersion = "other" }},
		{"nonce", func(a *Attestation, _ *walauthority.StreamObservation) { a.Marker.Nonce = "other" }},
		{"profile", func(a *Attestation, _ *walauthority.StreamObservation) { a.Profile = ProfileProduction }},
		{"primary storage", func(a *Attestation, _ *walauthority.StreamObservation) { a.PrimaryStorage = a.StandbyStorage }},
		{"standby storage", func(a *Attestation, _ *walauthority.StreamObservation) { a.StandbyStorage = a.PrimaryStorage }},
		{"storage evidence", func(a *Attestation, _ *walauthority.StreamObservation) { a.IntakeReceipts.FreshStorageSHA256 = "other" }},
		{"writer fence", func(a *Attestation, _ *walauthority.StreamObservation) { a.IntakeReceipts.WriterFenceSHA256 = "other" }},
		{"database certificate", func(a *Attestation, _ *walauthority.StreamObservation) { a.ServerCertificate = "other" }},
		{"replication identity", func(a *Attestation, _ *walauthority.StreamObservation) { a.ReplicationClient.Serial = "other" }},
		{"replication subject", func(a *Attestation, _ *walauthority.StreamObservation) {
			a.ReplicationClient.SubjectDN = "/CN=iori-postgres-replication"
		}},
		{"slot", func(a *Attestation, _ *walauthority.StreamObservation) { a.Slot = "other" }},
		{"sender PID", func(_ *Attestation, s *walauthority.StreamObservation) { s.SenderPID++ }},
		{"sender restart", func(_ *Attestation, s *walauthority.StreamObservation) { s.SenderStartedAt = now }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			otherClaim, otherSender := claim, sender
			tc.change(&otherClaim, &otherSender)
			got, err := consumptionReceipt(otherClaim, otherSender)
			if err != nil || got == want || !hexProof(got) {
				t.Fatalf("distinct spend evidence did not change its receipt: %v", err)
			}
		})
	}
	claim.IssuedAt, claim.ExpiresAt, claim.MinimumFlushLSN = now.Add(time.Second), now.Add(time.Minute), "1/C00"
	sender.FlushLSN, sender.ObservedAt = "1/C10", now.Add(time.Second)
	if got, err := consumptionReceipt(claim, sender); err != nil || got != want {
		t.Fatalf("fresh WAL observation changed stable evidence: %v", err)
	}
	if !validIntakeReceipt(IntakeUnspent, "") || !validIntakeReceipt(IntakeSpent, want) ||
		validIntakeReceipt(IntakeSpent, "") || validIntakeReceipt(IntakeUnspent, want) {
		t.Fatal("intake admitted a missing or out-of-phase receipt")
	}
}
