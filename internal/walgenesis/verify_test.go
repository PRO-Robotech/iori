// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walgenesis

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func testAttestation(now time.Time) Attestation {
	const primaryUID = "66215ba7-6e1b-4e8f-82b6-a032bd00935d"
	const standbyUID = "66215ba7-6e1b-4e8f-82b6-a032bd00935e"
	record := Record{
		Namespace: "prt-iori", Name: "iori-mvp", InstallationID: "iori-mvp",
		UID: "08f9940b-b94c-416d-9086-936640a868cf", ResourceVersion: "opaque-current-closed",
	}
	return Attestation{
		Version: 1, Profile: ProfileProduction,
		Record: record,
		Topology: walauthority.CNPGTopology{
			Namespace: record.Namespace, ClusterName: "iori-postgres", ClusterUID: "66215ba7-6e1b-4e8f-82b6-a032bd00935c",
			Primary: walauthority.CNPGInstance{
				PeerIdentity: "cnpg-" + primaryUID, PodName: "iori-postgres-1", PodUID: primaryUID,
				PodIP: netip.MustParseAddr("10.244.0.10"),
			},
			Standby: walauthority.CNPGInstance{
				PeerIdentity: "cnpg-" + standbyUID, PodName: "iori-postgres-2", PodUID: standbyUID,
				PodIP: netip.MustParseAddr("10.244.1.11"),
			},
		},
		Marker: Marker{
			AdmissionUID: record.UID, InstallationID: record.InstallationID,
			Nonce: strings.Repeat("18", 32), SystemIdentifier: "7719260657542762523", DatabaseOID: 16384, Timeline: initialTimeline,
		},
		PrimaryStorage: InstanceStorage{
			ClaimUID: "ab99a5f0-a020-42fe-80f5-b760c49f9910", VolumeUID: "ab99a5f0-a020-42fe-80f5-b760c49f9911",
			NodeUID: "ab99a5f0-a020-42fe-80f5-b760c49f9912",
		},
		StandbyStorage: InstanceStorage{
			ClaimUID: "ab99a5f0-a020-42fe-80f5-b760c49f9913", VolumeUID: "ab99a5f0-a020-42fe-80f5-b760c49f9914",
			NodeUID: "ab99a5f0-a020-42fe-80f5-b760c49f9915",
		},
		Placement: Placement{PrimaryFailureDomain: "region-a", StandbyFailureDomain: "region-b"},
		IntakeReceipts: IntakeReceipts{
			FreshStorageSHA256: strings.Repeat("ab", 32), InitDBSHA256: strings.Repeat("bc", 32), WriterFenceSHA256: strings.Repeat("cd", 32),
		},
		ServerCertificate: strings.Repeat("ef", 32),
		ReplicationClient: ReplicationClient{Role: "streaming_replica", SubjectDN: "/CN=streaming_replica", IssuerDN: "/CN=iori", Serial: "19"},
		Slot:              "_cnpg_iori_postgres_2",
		MinimumFlushLSN:   "1/BCB",
		IssuedAt:          now.Add(-time.Minute),
		ExpiresAt:         now.Add(time.Minute),
	}
}

func testKindAttestation(now time.Time) Attestation {
	claim := testAttestation(now)
	claim.Profile = ProfileKindSingleNode
	claim.Topology.Standby.PodIP = netip.MustParseAddr("10.244.0.11")
	claim.StandbyStorage.NodeUID = claim.PrimaryStorage.NodeUID
	claim.Placement = Placement{}
	return claim
}

func TestGenesisRequiresFreshSignedVirginAttestation(t *testing.T) {
	now := time.Now().UTC().Round(time.Second)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		change  func(*Attestation)
		alter   func([]byte) []byte
		corrupt bool
		valid   bool
	}{
		{name: "virgin witness", valid: true},
		{name: "same node", change: func(a *Attestation) { a.StandbyStorage.NodeUID = a.PrimaryStorage.NodeUID }},
		{name: "same physical failure domain", change: func(a *Attestation) { a.Placement.StandbyFailureDomain = a.Placement.PrimaryFailureDomain }},
		{name: "same persistent volume", change: func(a *Attestation) { a.StandbyStorage.VolumeUID = a.PrimaryStorage.VolumeUID }},
		{name: "prior WAL line", change: func(a *Attestation) { a.Marker.Timeline = "00000002" }},
		{name: "foreign marker", change: func(a *Attestation) { a.Marker.AdmissionUID = a.Topology.ClusterUID }},
		{name: "missing fresh storage receipt", change: func(a *Attestation) { a.IntakeReceipts.FreshStorageSHA256 = "" }},
		{name: "missing writer fence", change: func(a *Attestation) { a.IntakeReceipts.WriterFenceSHA256 = "" }},
		{name: "empty WAL floor", change: func(a *Attestation) { a.MinimumFlushLSN = "0/0" }},
		{name: "expired", change: func(a *Attestation) { a.ExpiresAt = now }},
		{name: "future", change: func(a *Attestation) { a.IssuedAt = now.Add(time.Second) }},
		{name: "invalid signature", corrupt: true},
		{name: "signed duplicate field", alter: func(data []byte) []byte {
			return bytes.Replace(data, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			claim := testAttestation(now)
			if test.change != nil {
				test.change(&claim)
			}
			payload, err := json.Marshal(claim)
			if err != nil {
				t.Fatal(err)
			}
			if test.alter != nil {
				payload = test.alter(payload)
			}
			signature := ed25519.Sign(private, append([]byte(ProfileProduction.SigningDomain()), payload...))
			if test.corrupt {
				signature[0] ^= 1
			}
			got, err := verifyAttestation(payload, signature, profileTrust{profile: ProfileProduction, key: public}, now)
			if (err == nil) != test.valid || (err != nil && !errors.Is(err, ErrUnproven)) {
				t.Fatalf("permit = %v, error = %v, want permitted %t", got, err, test.valid)
			}
		})
	}
}

func TestGenesisWitnessProfilesUseDistinctSignedScopes(t *testing.T) {
	now := time.Now().UTC().Round(time.Second)
	prodPublic, prodPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kindPublic, kindPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	production := testAttestation(now)
	kind := testKindAttestation(now)
	external := production
	external.ReplicationClient.SubjectDN = "/CN=external-replica"
	external.ReplicationClient.IssuerDN = "/CN=database-admin-ca"
	kindOpenBao := kind
	kindOpenBao.ReplicationClient.SubjectDN = "/CN=iori-postgres-replication"
	kindOpenBao.ReplicationClient.IssuerDN = "/CN=Iori Kind iori-postgres CA"
	kindOpenBaoStockSubject := kindOpenBao
	kindOpenBaoStockSubject.ReplicationClient.SubjectDN = "/CN=streaming_replica"
	kindOpenBaoForeignSubject := kindOpenBao
	kindOpenBaoForeignSubject.ReplicationClient.SubjectDN = "/CN=kaname-postgres-replication"
	prodConfig := Config{ProductionWitnessKey: prodPublic}
	kindConfig := Config{
		Profile: ProfileKindSingleNode, KindWitnessKey: kindPublic,
		KindPin: KindPin{AdmissionUID: kind.Record.UID, CNPGClusterUID: kind.Topology.ClusterUID, NodeUID: kind.PrimaryStorage.NodeUID},
	}
	for _, test := range []struct {
		name   string
		config Config
		claim  Attestation
		domain Profile
		key    ed25519.PrivateKey
		valid  bool
	}{
		{"implicit production", prodConfig, production, ProfileProduction, prodPrivate, true},
		{"externally enrolled mapped subject", prodConfig, external, ProfileProduction, prodPrivate, true},
		{"explicit production", Config{Profile: ProfileProduction, ProductionWitnessKey: prodPublic}, production, ProfileProduction, prodPrivate, true},
		{"pinned single-node lab", kindConfig, kind, ProfileKindSingleNode, kindPrivate, true},
		{"OpenBao cluster-specific replication", kindConfig, kindOpenBao, ProfileKindSingleNode, kindPrivate, true},
		{"OpenBao rejects stock replication subject", kindConfig, kindOpenBaoStockSubject, ProfileKindSingleNode, kindPrivate, false},
		{"OpenBao rejects foreign replication subject", kindConfig, kindOpenBaoForeignSubject, ProfileKindSingleNode, kindPrivate, false},
		{"lab cannot use production trust", prodConfig, kind, ProfileKindSingleNode, kindPrivate, false},
		{"production evidence cannot use lab trust", kindConfig, production, ProfileProduction, prodPrivate, false},
		{"valid production key on the lab domain", prodConfig, production, ProfileKindSingleNode, prodPrivate, false},
		{"valid production signature with lab payload", prodConfig, kind, ProfileProduction, prodPrivate, false},
		{"valid lab signature with production payload", kindConfig, production, ProfileKindSingleNode, kindPrivate, false},
		{"production default does not select lab key", Config{KindWitnessKey: kindPublic, KindPin: kindConfig.KindPin}, kind, ProfileKindSingleNode, kindPrivate, false},
		{"production rejects supplied Kind pin", Config{ProductionWitnessKey: prodPublic, KindPin: kindConfig.KindPin}, production, ProfileProduction, prodPrivate, false},
		{"lab rejects supplied production key", Config{Profile: ProfileKindSingleNode, ProductionWitnessKey: prodPublic, KindWitnessKey: kindPublic, KindPin: kindConfig.KindPin}, kind, ProfileKindSingleNode, kindPrivate, false},
		{"lab requires pin", Config{Profile: ProfileKindSingleNode, KindWitnessKey: kindPublic}, kind, ProfileKindSingleNode, kindPrivate, false},
		{"unknown profile", Config{Profile: "unknown", ProductionWitnessKey: prodPublic}, production, ProfileProduction, prodPrivate, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			trust, accepted := test.config.profileTrust()
			if !accepted {
				if test.valid {
					t.Fatal("refused the expected profile configuration")
				}
				return
			}
			payload, err := json.Marshal(test.claim)
			if err != nil {
				t.Fatal(err)
			}
			signature := ed25519.Sign(test.key, append([]byte(test.domain.SigningDomain()), payload...))
			got, err := verifyAttestation(payload, signature, trust, now)
			if (err == nil) != test.valid {
				t.Fatalf("signed profile verification = %v, want permitted %t", err, test.valid)
			}
			if test.valid && got.ReplicationClient != test.claim.ReplicationClient {
				t.Fatalf("verified replication client %+v, want %+v", got.ReplicationClient, test.claim.ReplicationClient)
			}
		})
	}
}

func TestKindGenesisRequiresTheIndependentlyPinnedSingleNode(t *testing.T) {
	now := time.Now().UTC().Round(time.Second)
	claim := testKindAttestation(now)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	expected := KindPin{AdmissionUID: claim.Record.UID, CNPGClusterUID: claim.Topology.ClusterUID, NodeUID: claim.PrimaryStorage.NodeUID}
	for _, test := range []struct {
		name   string
		change func(*Attestation, *KindPin)
	}{
		{"different admission", func(a *Attestation, p *KindPin) { p.AdmissionUID = a.Topology.Primary.PodUID }},
		{"different CNPG cluster", func(a *Attestation, p *KindPin) { p.CNPGClusterUID = a.Topology.Primary.PodUID }},
		{"different Kind node", func(a *Attestation, p *KindPin) { p.NodeUID = a.Topology.Primary.PodUID }},
		{"different standby node", func(a *Attestation, _ *KindPin) { a.StandbyStorage.NodeUID = a.Topology.Standby.PodUID }},
		{"lab claims production placement", func(a *Attestation, _ *KindPin) { a.Placement = Placement{"a", "b"} }},
		{"shared physical volume", func(a *Attestation, _ *KindPin) { a.StandbyStorage.VolumeUID = a.PrimaryStorage.VolumeUID }},
		{"shared physical Pod address", func(a *Attestation, _ *KindPin) { a.Topology.Standby.PodIP = a.Topology.Primary.PodIP }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate, pin := claim, expected
			test.change(&candidate, &pin)
			payload, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			signature := ed25519.Sign(private, append([]byte(ProfileKindSingleNode.SigningDomain()), payload...))
			trust := profileTrust{profile: ProfileKindSingleNode, key: public, kindPin: pin}
			if _, err := verifyAttestation(payload, signature, trust, now); !errors.Is(err, ErrUnproven) {
				t.Fatalf("Kind witness verification = %v, want ErrUnproven", err)
			}
		})
	}
}

type lineageFunc func(context.Context, walauthority.CNPGTopology) (LineageRead, error)

func (f lineageFunc) ReadInitialLineage(ctx context.Context, topology walauthority.CNPGTopology) (LineageRead, error) {
	return f(ctx, topology)
}

type streamFunc func(context.Context, walauthority.Admission) ([]walauthority.StreamObservation, error)

func (f streamFunc) ObserveStreams(ctx context.Context, a walauthority.Admission) ([]walauthority.StreamObservation, error) {
	return f(ctx, a)
}

func TestGenesisBracketsVirginLineageAndLiveFlushWithExactClosedRevision(t *testing.T) {
	now := time.Now().UTC()
	t.Run(string(ProfileProduction), func(t *testing.T) {
		testGenesisLineage(t, now, testAttestation(now))
	})
	t.Run(string(ProfileKindSingleNode), func(t *testing.T) {
		testGenesisLineage(t, now, testKindAttestation(now))
	})
}

func testGenesisLineage(t *testing.T, now time.Time, claim Attestation) {
	t.Helper()
	initial := kubeobserve.ClosedWALBootstrap{
		Namespace: claim.Record.Namespace, Name: claim.Record.Name, InstallationID: claim.Record.InstallationID, UID: claim.Record.UID,
		Profile: walauthority.Profile(claim.Profile), ResourceVersion: kubeobserve.ResourceVersion(claim.Record.ResourceVersion), Generation: "0",
	}
	lineage := LineageRead{
		State: LineageState{
			Topology: claim.Topology, PrimaryStorage: claim.PrimaryStorage, StandbyStorage: claim.StandbyStorage,
			PrimaryMarker: claim.Marker, StandbyMarker: claim.Marker, PrimaryIntake: IntakeUnspent, StandbyIntake: IntakeUnspent,
			BootstrapMethod: "initdb", WriterFenceSHA256: claim.IntakeReceipts.WriterFenceSHA256,
			Primary: store.Primary{
				NodeName: claim.Topology.ClusterName, SystemIdentifier: claim.Marker.SystemIdentifier, Timeline: initialTimeline,
				ServerAddress: claim.Topology.Primary.PodIP.String(), SynchronousStandbyNames: `FIRST 1 ("iori-postgres-2")`,
				FSYNC: true, FullPageWrites: true,
			},
		},
		InsertLSN: "1/BDC",
	}
	type inputs struct {
		closedBefore, closedAfter   kubeobserve.ClosedWALBootstrap
		lineageBefore, lineageAfter LineageRead
		streams                     []walauthority.StreamObservation
	}
	for _, test := range []struct {
		name   string
		change func(*inputs)
		valid  bool
	}{
		{name: "initial verified", valid: true},
		{name: "existing open", change: func(i *inputs) { i.closedBefore.Active = true }},
		{name: "previously opened", change: func(i *inputs) { i.closedBefore.Generation = "2" }},
		{name: "replaced closed record", change: func(i *inputs) { i.closedBefore.UID = claim.Topology.ClusterUID }},
		{name: "closed CAS conflict", change: func(i *inputs) { i.closedAfter.ResourceVersion = "other-rv" }},
		{name: "recovery bootstrap", change: func(i *inputs) { i.lineageBefore.State.BootstrapMethod = "recovery" }},
		{name: "logical import after initdb", change: func(i *inputs) { i.lineageBefore.State.ImportOrRecovery = true }},
		{name: "cloned storage", change: func(i *inputs) { i.lineageBefore.State.SourcedStorage = true }},
		{name: "existing volume", change: func(i *inputs) { i.lineageBefore.State.PrimaryStorage.VolumeUID = claim.StandbyStorage.VolumeUID }},
		{name: "old database with same name", change: func(i *inputs) { i.lineageBefore.State.PrimaryMarker.Nonce = strings.Repeat("63", 32) }},
		{name: "missing standby marker", change: func(i *inputs) { i.lineageBefore.State.StandbyMarker = Marker{} }},
		{name: "closed Kubernetes rollback with spent database nonce", change: func(i *inputs) { i.lineageBefore.State.PrimaryIntake = "spent" }},
		{name: "unobserved standby intake state", change: func(i *inputs) { i.lineageBefore.State.StandbyIntake = "" }},
		{name: "nonce used by concurrent publisher", change: func(i *inputs) { i.lineageAfter.State.PrimaryIntake = "spent" }},
		{name: "primary timeline changed", change: func(i *inputs) { i.lineageBefore.State.Primary.Timeline = "00000002" }},
		{name: "writer fence changed", change: func(i *inputs) { i.lineageAfter.State.WriterFenceSHA256 = strings.Repeat("7a", 32) }},
		{name: "stale flush below current boundary", change: func(i *inputs) { i.streams[0].FlushLSN = "1/BCB" }},
		{name: "stale stream read", change: func(i *inputs) { i.streams[0].ObservedAt = now.Add(-time.Second) }},
		{name: "ambiguous slot", change: func(i *inputs) { i.streams = append(i.streams, i.streams[0]) }},
		{name: "wrong WAL slot", change: func(i *inputs) { i.streams[0].Channel = "_cnpg_other" }},
		{name: "sender incarnation unknown", change: func(i *inputs) { i.streams[0].SenderStartedAt = time.Time{} }},
		{name: "replaced standby Pod", change: func(i *inputs) { i.lineageAfter.State.Topology.Standby.PodUID = claim.Topology.Primary.PodUID }},
	} {
		t.Run(test.name, func(t *testing.T) {
			sample := walauthority.StreamObservation{
				ObservedAt: now, Generation: 1, Primary: lineage.State.Primary,
				PrimaryPeerIdentity: claim.Topology.Primary.PeerIdentity, StandbyPeerIdentity: claim.Topology.Standby.PeerIdentity,
				ApplicationName: claim.Topology.Standby.PodName, Channel: claim.Slot, SystemIdentifier: claim.Marker.SystemIdentifier,
				Timeline: initialTimeline, FlushLSN: "1/BE0", SenderPID: 105, SenderStartedAt: now.Add(-time.Second),
			}
			input := inputs{initial, initial, lineage, lineage, []walauthority.StreamObservation{sample}}
			if test.change != nil {
				test.change(&input)
			}
			var order []string
			closedReads := 0
			lineageReads := 0
			readers := liveReaders{
				now: func() time.Time { return now },
				closed: func(context.Context) (kubeobserve.ClosedWALBootstrap, error) {
					closedReads++
					order = append(order, "closed")
					if closedReads == 1 {
						return input.closedBefore, nil
					}
					return input.closedAfter, nil
				},
				lineage: lineageFunc(func(_ context.Context, topology walauthority.CNPGTopology) (LineageRead, error) {
					if topology != claim.Topology {
						t.Fatal("read unpinned topology")
					}
					lineageReads++
					order = append(order, "lineage")
					if lineageReads == 1 {
						return input.lineageBefore, nil
					}
					return input.lineageAfter, nil
				}),
				streams: streamFunc(func(_ context.Context, a walauthority.Admission) ([]walauthority.StreamObservation, error) {
					order = append(order, "streams")
					if a.Revision != 0 || a.Generation != 1 || !a.Active || a.Profile != walauthority.Profile(claim.Profile) ||
						a.Primary != lineage.State.Primary || a.Standby.Channel != claim.Slot || a.Standby.Remote != (claim.Profile == ProfileProduction) {
						t.Fatalf("unexpected in-memory candidate: %+v", a)
					}
					return input.streams, nil
				}),
			}
			checked, err := readers.verify(t.Context(), claim, IntakeUnspent)
			proof := checked.proof
			if (err == nil) != test.valid || (err != nil && !errors.Is(err, ErrUnproven)) {
				t.Fatalf("proof = %+v, error = %v, want permitted %t", proof, err, test.valid)
			}
			if !test.valid && proof != (Verified{}) {
				t.Fatalf("deny returned a candidate: %+v", proof)
			}
			if test.valid {
				profile := claim.Profile
				if profile == ProfileProduction {
					profile = ""
				}
				plan, err := proof.PlanFor(profile, initial)
				if err != nil || plan.Profile != claim.Profile || plan.Record != claim.Record || plan.FlushLSN != sample.FlushLSN ||
					plan.Nonce != claim.Marker.Nonce || plan.Candidate.Standby.Remote != (claim.Profile == ProfileProduction) ||
					!slices.Equal(order, []string{"closed", "lineage", "streams", "lineage", "closed"}) {
					t.Fatalf("unexpected plan %+v, error %v and order %v", plan, err, order)
				}
				if _, valid := walauthority.DecodeAdmissionRecord(productionWireRecord(t, plan.Candidate), claim.Record.InstallationID); valid != (claim.Profile == ProfileProduction) {
					t.Fatalf("production decoder accepted = %t for %s", valid, claim.Profile)
				}
				otherProfile := ProfileKindSingleNode
				if claim.Profile == ProfileKindSingleNode {
					otherProfile = ""
				}
				if plan, err := proof.PlanFor(otherProfile, initial); plan != (PublicationPlan{}) || !errors.Is(err, ErrUnproven) {
					t.Fatalf("cross-profile publication plan = %+v, error %v", plan, err)
				}
				for _, change := range []func(*kubeobserve.ClosedWALBootstrap){
					func(r *kubeobserve.ClosedWALBootstrap) { r.ResourceVersion = "other-rv" },
					func(r *kubeobserve.ClosedWALBootstrap) { r.UID = claim.Topology.ClusterUID },
					func(r *kubeobserve.ClosedWALBootstrap) { r.Profile = walauthority.Profile(otherProfile) },
					func(r *kubeobserve.ClosedWALBootstrap) { r.Generation = "1" },
					func(r *kubeobserve.ClosedWALBootstrap) { r.Active = true },
				} {
					otherRecord := initial
					change(&otherRecord)
					if plan, err := proof.PlanFor(claim.Profile, otherRecord); plan != (PublicationPlan{}) || !errors.Is(err, ErrUnproven) {
						t.Fatalf("publication against other record %+v = %+v, error %v", otherRecord, plan, err)
					}
				}
				proof.plan.ExpiresAt = now
				if plan, err := proof.PlanFor(claim.Profile, initial); plan != (PublicationPlan{}) || !errors.Is(err, ErrUnproven) {
					t.Fatalf("expired publication plan = %+v, error %v", plan, err)
				}
			}
		})
	}
}

func productionWireRecord(t *testing.T, candidate walauthority.Admission) []byte {
	t.Helper()
	primary, standby := candidate.Primary, candidate.Standby
	record, err := json.Marshal(map[string]any{
		"version": 1, "installationId": candidate.InstallationID, "generation": "1", "active": candidate.Active,
		"primaryPeerIdentity": candidate.PrimaryPeerIdentity,
		"primary": map[string]any{
			"nodeName": primary.NodeName, "systemIdentifier": primary.SystemIdentifier, "timeline": primary.Timeline,
			"serverAddress": primary.ServerAddress, "recovery": primary.Recovery, "synchronousStandbyNames": primary.SynchronousStandbyNames,
			"fsync": primary.FSYNC, "fullPageWrites": primary.FullPageWrites,
		},
		"standby": map[string]any{
			"applicationName": standby.ApplicationName, "peerIdentity": standby.PeerIdentity, "channel": standby.Channel, "remote": standby.Remote,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return record
}
