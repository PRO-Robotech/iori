// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walgenesis

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

// LineageReader measures current facts from the pinned Kubernetes API and
// read-only, peer-verified SQL connections. Its writer fence digest must come
// from a current, enforced fence with verified continuity since intake.
type LineageReader interface {
	ReadInitialLineage(context.Context, walauthority.CNPGTopology) (LineageRead, error)
}

type LineageState struct {
	Topology                  walauthority.CNPGTopology
	Primary                   store.Primary
	PrimaryStorage            InstanceStorage
	StandbyStorage            InstanceStorage
	PrimaryMarker             Marker
	StandbyMarker             Marker
	PrimaryIntake             IntakeState
	StandbyIntake             IntakeState
	PrimaryReceipt            string
	StandbyReceipt            string
	PrimaryPublicationStarted bool
	StandbyPublicationStarted bool
	BootstrapMethod           string
	ImportOrRecovery          bool
	SourcedStorage            bool
	WriterFenceSHA256         string
}

// IntakeState is read from the durable nonce record on each physical peer.
type IntakeState string

const IntakeUnspent IntakeState = "unspent"

// LineageRead gives the primary insert LSN measured after the committed
// bootstrap marker was read. An LSN sampled inside its transaction is not
// proof of durability of the marker.
type LineageRead struct {
	State     LineageState
	InsertLSN string
}

type Config struct {
	Kubernetes           kubeobserve.WALAdmissionConfig
	Profile              Profile
	ProductionWitnessKey ed25519.PublicKey
	KindWitnessKey       ed25519.PublicKey
	KindPin              KindPin
	Peers                map[walauthority.PeerIdentity]walauthority.PostgresPeerConfig
	MaxReplyAge          time.Duration
	Lineage              LineageReader
}

// Verified can only yield a plan to the publisher for its installed profile
// and exact record. It can neither consume a nonce nor update a WALAdmission.
type Verified struct {
	plan       PublicationPlan
	claim      Attestation
	sender     walauthority.StreamObservation
	witness    [sha256.Size]byte
	kubeOrigin string
	kubeRoots  *x509.CertPool
}

// PublicationPlan carries the physical evidence and exact CAS precondition.
// A publisher still needs to durably consume the nonce before the CAS.
type PublicationPlan struct {
	Profile    Profile
	Record     Record
	Candidate  walauthority.Admission
	Nonce      string
	FlushLSN   string
	ObservedAt time.Time
	ExpiresAt  time.Time
}

// PlanFor checks the publisher's trusted profile and fresh closed record
// before handing over the candidate. An omitted profile means production.
func (v Verified) PlanFor(profile Profile, current kubeobserve.ClosedWALBootstrap) (PublicationPlan, error) {
	now := time.Now()
	if v.plan.Profile != expectedProfile(profile) || !v.plan.Record.valid() || !v.plan.Record.matchesClosed(current, v.plan.Profile) ||
		v.plan.ObservedAt.IsZero() || now.Before(v.plan.ObservedAt) || !now.Before(v.plan.ExpiresAt) {
		return PublicationPlan{}, ErrUnproven
	}
	return v.plan, nil
}

// Verify reads the initial closed admission, native CNPG topology and WAL.
// Both profiles use the CNPG observer with its existing SQL TLS pins,
// physical slot checks and Kubernetes readback.
func Verify(ctx context.Context, config Config, payload, signature []byte) (Verified, error) {
	checked, err := verifyLiveIntake(ctx, config, payload, signature, IntakeUnspent)
	return checked.proof, err
}

// RecoverKindConsumption observes a previously committed, still unclaimed
// Kind spend on both physical peers. It performs no SQL or Kubernetes writes.
func RecoverKindConsumption(ctx context.Context, config Config, payload, signature []byte) (Consumed, error) {
	if config.Profile != ProfileKindSingleNode {
		return Consumed{}, ErrUnproven
	}
	checked, err := verifyLiveIntake(ctx, config, payload, signature, IntakeSpent)
	if err != nil {
		return Consumed{}, err
	}
	return Consumed{verified: checked.proof, boundary: checked.intake.InsertLSN,
		confirmed: checked.proof.sender, receipt: checked.intake.State.PrimaryReceipt}, nil
}

type verifiedIntake struct {
	proof  Verified
	intake LineageRead
}

func verifyLiveIntake(ctx context.Context, config Config, payload, signature []byte, expected IntakeState) (verifiedIntake, error) {
	trust, valid := config.profileTrust()
	if !valid {
		return verifiedIntake{}, ErrUnproven
	}
	claim, err := verifyAttestation(payload, signature, trust, time.Now())
	if err != nil || config.Lineage == nil || !claim.matchesInstallation(config.Kubernetes) || !claim.matchesPeerPins(config.Peers) {
		return verifiedIntake{}, ErrUnproven
	}
	ctx, cancel := context.WithDeadline(ctx, claim.ExpiresAt)
	defer cancel()
	reader, err := kubeobserve.NewWALAdmissionReader(config.Kubernetes)
	if err != nil {
		return verifiedIntake{}, fmt.Errorf("%w: Kubernetes trust", ErrUnproven)
	}
	defer reader.Close()
	observer, err := walauthority.NewCNPGPostgresObserverForProfile(ctx, config.Peers, config.MaxReplyAge, claim.Topology, reader, walauthority.Profile(claim.Profile))
	if err != nil {
		return verifiedIntake{}, fmt.Errorf("%w: CNPG trust", ErrUnproven)
	}
	defer observer.Close()
	readers := liveReaders{
		closed: func(ctx context.Context) (kubeobserve.ClosedWALBootstrap, error) {
			return kubeobserve.VerifyInitialClosedWALAdmission(ctx, config.Kubernetes)
		},
		lineage: config.Lineage, streams: observer, now: time.Now,
	}
	checked, err := readers.verify(ctx, claim, expected)
	if err != nil {
		return verifiedIntake{}, err
	}
	checked.proof.witness = sha256.Sum256(trust.key)
	checked.proof.kubeOrigin = config.Kubernetes.Origin
	checked.proof.kubeRoots = config.Kubernetes.RootCAs.Clone()
	return checked, nil
}

type liveReaders struct {
	closed  func(context.Context) (kubeobserve.ClosedWALBootstrap, error)
	lineage LineageReader
	streams walauthority.StreamObserver
	now     func() time.Time
}

func (r liveReaders) verify(ctx context.Context, claim Attestation, expected IntakeState) (verifiedIntake, error) {
	started := r.now()
	if !claim.validAt(started) {
		return verifiedIntake{}, ErrUnproven
	}
	closed, err := r.closed(ctx)
	if err != nil || !claim.Record.matchesClosed(closed, claim.Profile) {
		return verifiedIntake{}, fmt.Errorf("%w: initial closed revision", ErrUnproven)
	}
	before, err := r.lineage.ReadInitialLineage(ctx, claim.Topology)
	boundary := walPosition(before.InsertLSN)
	if err != nil || !claim.matchesLineage(before.State) ||
		!before.State.matchesIntake(expected, before.State.PrimaryReceipt, false) || boundary == 0 {
		return verifiedIntake{}, fmt.Errorf("%w: initial database lineage", ErrUnproven)
	}
	candidate := walauthority.Admission{
		InstallationID: claim.Record.InstallationID, Profile: walauthority.Profile(claim.Profile), Generation: 1, Active: true,
		Primary:             before.State.Primary,
		PrimaryPeerIdentity: claim.Topology.Primary.PeerIdentity,
		Standby: walauthority.StandbyAdmission{
			ApplicationName: claim.Topology.Standby.PodName, Channel: claim.Slot, PeerIdentity: claim.Topology.Standby.PeerIdentity,
			Remote: claim.Profile == ProfileProduction,
		},
	}
	samples, err := r.streams.ObserveStreams(ctx, candidate)
	if err != nil || len(samples) != 1 || !provesFlush(samples[0], candidate, started, r.now(), max(boundary, walPosition(claim.MinimumFlushLSN))) {
		return verifiedIntake{}, fmt.Errorf("%w: synchronous WAL flush", ErrUnproven)
	}
	if expected == IntakeSpent {
		receipt, err := consumptionReceipt(claim, samples[0])
		if err != nil || receipt != before.State.PrimaryReceipt {
			return verifiedIntake{}, fmt.Errorf("%w: consumed receipt differs from current physical lineage", ErrUnproven)
		}
	}
	after, err := r.lineage.ReadInitialLineage(ctx, claim.Topology)
	if err != nil || after.State != before.State || walPosition(after.InsertLSN) < boundary {
		return verifiedIntake{}, fmt.Errorf("%w: lineage changed during verification", ErrUnproven)
	}
	current, err := r.closed(ctx)
	if err != nil || current != closed || ctx.Err() != nil || !claim.validAt(r.now()) {
		return verifiedIntake{}, fmt.Errorf("%w: closed revision or authority changed during verification", ErrUnproven)
	}
	return verifiedIntake{intake: before, proof: Verified{
		claim: claim, sender: samples[0],
		plan: PublicationPlan{
			Profile: claim.Profile, Record: claim.Record, Candidate: candidate, Nonce: claim.Marker.Nonce,
			FlushLSN: samples[0].FlushLSN, ObservedAt: samples[0].ObservedAt, ExpiresAt: claim.ExpiresAt,
		},
	}}, nil
}

func (a Attestation) matchesInstallation(config kubeobserve.WALAdmissionConfig) bool {
	return walauthority.Profile(a.Profile).Matches(config.Profile) && config.UID == a.Record.UID && config.InstallationID == a.Record.InstallationID &&
		config.Namespace == a.Record.Namespace && config.Name == a.Record.Name
}

func (a Attestation) matchesPeerPins(peers map[walauthority.PeerIdentity]walauthority.PostgresPeerConfig) bool {
	primary, primaryOK := peers[a.Topology.Primary.PeerIdentity]
	standby, standbyOK := peers[a.Topology.Standby.PeerIdentity]
	return len(peers) == 2 && primaryOK && standbyOK && hex.EncodeToString(primary.CertificateSHA256[:]) == a.ServerCertificate &&
		standby.CertificateSHA256 == primary.CertificateSHA256 && standby.ReplicationClient == walauthority.ReplicationClient(a.ReplicationClient)
}

func (r Record) matchesClosed(closed kubeobserve.ClosedWALBootstrap, profile Profile) bool {
	return walauthority.Profile(profile).Matches(closed.Profile) && !closed.Active && closed.Generation == "0" && closed.UID == r.UID && closed.Name == r.Name &&
		closed.Namespace == r.Namespace && closed.InstallationID == r.InstallationID && string(closed.ResourceVersion) == r.ResourceVersion
}

func (a Attestation) matchesLineage(state LineageState) bool {
	return state.Topology == a.Topology && state.BootstrapMethod == "initdb" && !state.ImportOrRecovery && !state.SourcedStorage &&
		state.PrimaryStorage == a.PrimaryStorage && state.StandbyStorage == a.StandbyStorage &&
		state.PrimaryMarker == a.Marker && state.StandbyMarker == a.Marker &&
		state.WriterFenceSHA256 == a.IntakeReceipts.WriterFenceSHA256 &&
		state.Primary.NodeName == a.Topology.ClusterName && state.Primary.SystemIdentifier == a.Marker.SystemIdentifier &&
		state.Primary.Timeline == a.Marker.Timeline && state.Primary.ServerAddress == a.Topology.Primary.PodIP.String() &&
		!state.Primary.Recovery && state.Primary.FSYNC && state.Primary.FullPageWrites
}

func (s LineageState) matchesIntake(state IntakeState, receipt string, publicationStarted bool) bool {
	return validIntakeReceipt(state, receipt) && s.PrimaryIntake == state && s.StandbyIntake == state &&
		s.PrimaryReceipt == receipt && s.StandbyReceipt == receipt &&
		s.PrimaryPublicationStarted == publicationStarted && s.StandbyPublicationStarted == publicationStarted
}

func provesFlush(o walauthority.StreamObservation, grant walauthority.Admission, started, ended time.Time, floor uint64) bool {
	return !o.ObservedAt.Before(started) && !o.ObservedAt.After(ended) &&
		o.Generation == grant.Generation && o.Primary == grant.Primary && o.PrimaryPeerIdentity == grant.PrimaryPeerIdentity &&
		o.StandbyPeerIdentity == grant.Standby.PeerIdentity && o.ApplicationName == grant.Standby.ApplicationName &&
		o.Channel == grant.Standby.Channel && o.SystemIdentifier == grant.Primary.SystemIdentifier && o.Timeline == initialTimeline &&
		o.SenderPID > 0 && !o.SenderStartedAt.IsZero() && !o.SenderStartedAt.After(o.ObservedAt) && floor != 0 && walPosition(o.FlushLSN) >= floor
}

func walPosition(value string) uint64 {
	upper, lower, separated := strings.Cut(value, "/")
	if !separated || len(upper) > 8 || len(lower) > 8 {
		return 0
	}
	hi, hiErr := strconv.ParseUint(upper, 16, 32)
	lo, loErr := strconv.ParseUint(lower, 16, 32)
	if hiErr != nil || loErr != nil {
		return 0
	}
	return hi<<32 | lo
}
