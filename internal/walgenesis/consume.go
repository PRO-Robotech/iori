// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walgenesis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const advanceIntakeSQL = `SELECT iori_wal_genesis.advance_intake($1, $2, $3, $4, $5, $6, $7, $8, $9,
	$10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`

// ErrConsumptionUnconfirmed means the marker might have been spent without
// sufficient evidence to publish an admission. A caller must not retry the
// consume operation based on this result.
var ErrConsumptionUnconfirmed = fmt.Errorf("%w: WAL genesis consumption unconfirmed", ErrUnproven)

type ConsumeConfig struct {
	Verification Config
	Database     *pgxpool.Config
}

// Consumed is an opaque receipt for a committed consume and its synchronous
// durability on the same physical peer. It never publishes a WALAdmission.
type Consumed struct {
	verified  Verified
	boundary  string
	confirmed walauthority.StreamObservation
	receipt   string
	armed     bool
}

type ConsumptionPlan struct {
	PublicationPlan
	PostCommitFlushLSN string
}

// PlanFor requires another exact closed read for the eventual publication CAS.
func (c Consumed) PlanFor(profile Profile, current kubeobserve.ClosedWALBootstrap) (ConsumptionPlan, error) {
	plan, err := c.verified.PlanFor(profile, current)
	if err != nil || !hexProof(c.receipt) || (plan.Profile == ProfileKindSingleNode && !c.armed) ||
		walPosition(c.boundary) == 0 || walPosition(c.confirmed.FlushLSN) < walPosition(c.boundary) ||
		c.confirmed.ObservedAt.Before(plan.ObservedAt) {
		return ConsumptionPlan{}, ErrUnproven
	}
	plan.FlushLSN = c.confirmed.FlushLSN
	plan.ObservedAt = c.confirmed.ObservedAt
	return ConsumptionPlan{PublicationPlan: plan, PostCommitFlushLSN: c.boundary}, nil
}

// Consume spends only the signed genesis nonce on its pinned primary. It
// checks the original sender both before the transaction and after a confirmed
// remote-apply commit, then verifies the spent marker on both physical peers.
func Consume(ctx context.Context, config ConsumeConfig, proof Verified) (Consumed, error) {
	ctx, cancel := context.WithDeadline(ctx, proof.plan.ExpiresAt)
	defer cancel()
	operations, closeReaders, err := openConsumptionReaders(ctx, config, proof)
	if err != nil {
		return Consumed{}, err
	}
	defer closeReaders()
	return operations.consume(ctx, proof)
}

// ArmKindPublication claims the single Kind publication attempt on both
// physical copies before permitting the caller to issue the Kubernetes CAS.
// A restarted caller can recover an earlier spend only before this claim.
func ArmKindPublication(ctx context.Context, config ConsumeConfig, consumed Consumed) (Consumed, error) {
	proof := consumed.verified
	if proof.claim.Profile != ProfileKindSingleNode || consumed.armed || !hexProof(consumed.receipt) ||
		walPosition(consumed.boundary) == 0 || walPosition(consumed.confirmed.FlushLSN) < walPosition(consumed.boundary) {
		return Consumed{}, ErrUnproven
	}
	ctx, cancel := context.WithDeadline(ctx, proof.plan.ExpiresAt)
	defer cancel()
	operations, closeReaders, err := openConsumptionReaders(ctx, config, proof)
	if err != nil {
		return Consumed{}, err
	}
	defer closeReaders()
	return operations.arm(ctx, consumed)
}

func openConsumptionReaders(ctx context.Context, config ConsumeConfig, proof Verified) (consumptionReaders, func(), error) {
	verification, claim := config.Verification, proof.claim
	trust, valid := verification.profileTrust()
	if !valid || !trust.matches(claim) || sha256.Sum256(trust.key) != proof.witness || verification.Lineage == nil ||
		!claim.matchesInstallation(verification.Kubernetes) || !claim.matchesPeerPins(verification.Peers) ||
		proof.kubeRoots == nil || verification.Kubernetes.RootCAs == nil || !proof.kubeRoots.Equal(verification.Kubernetes.RootCAs) ||
		proof.kubeOrigin != verification.Kubernetes.Origin {
		return consumptionReaders{}, nil, ErrUnproven
	}
	reader, err := kubeobserve.NewWALAdmissionReader(verification.Kubernetes)
	if err != nil {
		return consumptionReaders{}, nil, fmt.Errorf("%w: Kubernetes consumption trust", ErrUnproven)
	}
	observer, err := walauthority.NewCNPGPostgresObserverForProfile(ctx, verification.Peers, verification.MaxReplyAge,
		claim.Topology, reader, walauthority.Profile(claim.Profile))
	if err != nil {
		reader.Close()
		return consumptionReaders{}, nil, fmt.Errorf("%w: CNPG consumption trust", ErrUnproven)
	}
	operations := consumptionReaders{
		liveReaders: liveReaders{
			closed: func(ctx context.Context) (kubeobserve.ClosedWALBootstrap, error) {
				return kubeobserve.VerifyInitialClosedWALAdmission(ctx, verification.Kubernetes)
			},
			lineage: verification.Lineage, streams: observer, now: time.Now,
		},
		advance: func(ctx context.Context, sample walauthority.StreamObservation, receipt string, arm bool) (IntakeRead, error) {
			peer := IntakePeer{
				Database: config.Database, Topology: claim.Topology, Identity: claim.Topology.Primary.PeerIdentity,
				CertificateSHA256: verification.Peers[claim.Topology.Primary.PeerIdentity].CertificateSHA256,
			}
			conn, err := connectIntake(ctx, peer, consumerLogin)
			if err != nil {
				return IntakeRead{}, err
			}
			defer conn.db.Close(ctx)
			return conn.advance(ctx, claim, sample, receipt, arm)
		},
	}
	return operations, func() {
		observer.Close()
		reader.Close()
	}, nil
}

type consumptionReaders struct {
	liveReaders
	advance func(context.Context, walauthority.StreamObservation, string, bool) (IntakeRead, error)
}

func (r consumptionReaders) consume(ctx context.Context, proof Verified) (Consumed, error) {
	claim := proof.claim
	closed, err := r.closed(ctx)
	if err != nil {
		return Consumed{}, fmt.Errorf("%w: closed revision before consume", ErrUnproven)
	}
	plan, err := proof.PlanFor(claim.Profile, closed)
	if err != nil {
		return Consumed{}, err
	}
	lineage, err := r.lineage.ReadInitialLineage(ctx, claim.Topology)
	if err != nil || !claim.matchesLineage(lineage.State) || !lineage.State.matchesIntake(IntakeUnspent, "", false) ||
		lineage.State.Primary != plan.Candidate.Primary || walPosition(lineage.InsertLSN) == 0 {
		return Consumed{}, fmt.Errorf("%w: lineage before consume", ErrUnproven)
	}
	before, err := r.waitForFlush(ctx, proof, max(walPosition(plan.FlushLSN), walPosition(lineage.InsertLSN)))
	if err != nil {
		return Consumed{}, fmt.Errorf("%w: physical peer before consume", ErrUnproven)
	}
	receipt, err := consumptionReceipt(claim, before)
	if err != nil {
		return Consumed{}, fmt.Errorf("%w: stable spend evidence", ErrUnproven)
	}
	current, err := r.closed(ctx)
	if err != nil || current != closed || ctx.Err() != nil || !claim.validAt(r.now()) {
		return Consumed{}, fmt.Errorf("%w: closed revision at consume", ErrUnproven)
	}
	return r.advanceAndConfirm(ctx, proof, closed, before, receipt, false)
}

func (r consumptionReaders) arm(ctx context.Context, consumed Consumed) (Consumed, error) {
	proof := consumed.verified
	claim := proof.claim
	closed, err := r.closed(ctx)
	if err != nil {
		return Consumed{}, fmt.Errorf("%w: closed revision before publication claim", ErrUnproven)
	}
	plan, err := proof.PlanFor(ProfileKindSingleNode, closed)
	if err != nil {
		return Consumed{}, err
	}
	lineage, err := r.lineage.ReadInitialLineage(ctx, claim.Topology)
	if err != nil || !claim.matchesLineage(lineage.State) || !lineage.State.matchesIntake(IntakeSpent, consumed.receipt, false) ||
		lineage.State.Primary != plan.Candidate.Primary || walPosition(lineage.InsertLSN) < walPosition(consumed.boundary) {
		return Consumed{}, fmt.Errorf("%w: lineage before publication claim", ErrUnproven)
	}
	before, err := r.waitForFlush(ctx, proof, max(walPosition(consumed.confirmed.FlushLSN), walPosition(lineage.InsertLSN)))
	if err != nil {
		return Consumed{}, fmt.Errorf("%w: physical peer before publication claim", ErrUnproven)
	}
	current, err := r.closed(ctx)
	if err != nil || current != closed || ctx.Err() != nil || !claim.validAt(r.now()) {
		return Consumed{}, fmt.Errorf("%w: closed revision at publication claim", ErrUnproven)
	}
	return r.advanceAndConfirm(ctx, proof, closed, before, consumed.receipt, true)
}

func (r consumptionReaders) advanceAndConfirm(ctx context.Context, proof Verified, closed kubeobserve.ClosedWALBootstrap,
	before walauthority.StreamObservation, receipt string, arm bool,
) (Consumed, error) {
	claim := proof.claim
	spent, err := r.advance(ctx, before, receipt, arm)
	if err != nil || spent.State != IntakeSpent || spent.ConsumeReceipt != receipt || spent.PublicationStarted != arm ||
		spent.Marker != claim.Marker || spent.Recovery || spent.ServerAddress != proof.plan.Candidate.Primary.ServerAddress ||
		walPosition(spent.FlushLSN) <= walPosition(before.FlushLSN) {
		return Consumed{}, fmt.Errorf("%w: post-commit primary flush", ErrConsumptionUnconfirmed)
	}
	confirmed, err := r.waitForFlush(ctx, proof, walPosition(spent.FlushLSN))
	if err != nil {
		return Consumed{}, fmt.Errorf("%w: physical peer or flush after consume", ErrConsumptionUnconfirmed)
	}
	after, err := r.lineage.ReadInitialLineage(ctx, claim.Topology)
	state := after.State
	if err != nil || !state.matchesIntake(IntakeSpent, receipt, arm) || walPosition(after.InsertLSN) < walPosition(spent.FlushLSN) {
		return Consumed{}, fmt.Errorf("%w: spent marker on both peers", ErrConsumptionUnconfirmed)
	}
	if !claim.matchesLineage(state) || state.Primary != proof.plan.Candidate.Primary {
		return Consumed{}, fmt.Errorf("%w: lineage after consume", ErrConsumptionUnconfirmed)
	}
	current, err := r.closed(ctx)
	if err != nil || current != closed || ctx.Err() != nil || !claim.validAt(r.now()) {
		return Consumed{}, fmt.Errorf("%w: closed revision after consume", ErrConsumptionUnconfirmed)
	}
	return Consumed{verified: proof, boundary: spent.FlushLSN, confirmed: confirmed, receipt: receipt, armed: arm}, nil
}

// consumptionReceipt binds the one-time SQL transition to the stable attested
// installation and sender. Deadline and WAL observations remain live checks.
func consumptionReceipt(claim Attestation, sender walauthority.StreamObservation) (string, error) {
	if sender.SenderPID <= 0 || sender.SenderStartedAt.IsZero() {
		return "", ErrUnproven
	}
	claim.IssuedAt, claim.ExpiresAt, claim.MinimumFlushLSN = time.Time{}, time.Time{}, ""
	encoded, err := json.Marshal(struct {
		Attestation     Attestation `json:"attestation"`
		SenderPID       int32       `json:"senderPid"`
		SenderStartedAt time.Time   `json:"senderStartedAt"`
	}{claim, sender.SenderPID, sender.SenderStartedAt.UTC()})
	if err != nil {
		return "", ErrUnproven
	}
	digest := sha256.Sum256(append([]byte("iori.wal.genesis-consumption.v1\x00"), encoded...))
	return hex.EncodeToString(digest[:]), nil
}

func (r consumptionReaders) observe(ctx context.Context, proof Verified) (walauthority.StreamObservation, error) {
	started := r.now()
	samples, err := r.streams.ObserveStreams(ctx, proof.plan.Candidate)
	if err != nil || len(samples) != 1 || !provesFlush(samples[0], proof.plan.Candidate, started, r.now(), walPosition(proof.plan.FlushLSN)) ||
		samples[0].SenderPID != proof.sender.SenderPID || !samples[0].SenderStartedAt.Equal(proof.sender.SenderStartedAt) {
		return walauthority.StreamObservation{}, ErrUnproven
	}
	return samples[0], nil
}

func (r consumptionReaders) waitForFlush(ctx context.Context, proof Verified, boundary uint64) (walauthority.StreamObservation, error) {
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for {
		sample, err := r.observe(ctx, proof)
		if err != nil {
			return walauthority.StreamObservation{}, err
		}
		if walPosition(sample.FlushLSN) >= boundary {
			return sample, nil
		}
		select {
		case <-ctx.Done():
			return walauthority.StreamObservation{}, ctx.Err()
		case <-poll.C:
		}
	}
}

func (p *intakeConnection) advance(ctx context.Context, claim Attestation, sample walauthority.StreamObservation, receipt string, arm bool) (IntakeRead, error) {
	if p.standby || !p.validSession() || p.address != sample.Primary.ServerAddress || !hexProof(receipt) {
		return IntakeRead{}, ErrUnproven
	}
	tx, err := p.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return IntakeRead{}, ErrUnproven
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = 'remote_apply'`); err != nil {
		return IntakeRead{}, ErrUnproven
	}
	m, replication := claim.Marker, claim.ReplicationClient
	var updated bool
	err = tx.QueryRow(ctx, advanceIntakeSQL, m.AdmissionUID, m.InstallationID, m.Nonce, m.SystemIdentifier, int64(m.DatabaseOID), m.Timeline,
		sample.Primary.NodeName, sample.Primary.ServerAddress, sample.Primary.SynchronousStandbyNames,
		sample.Channel, sample.ApplicationName, claim.Topology.Standby.PodIP.String(), replication.Role, replication.SubjectDN,
		replication.IssuerDN, replication.Serial, sample.SenderPID, sample.SenderStartedAt, receipt, arm).Scan(&updated)
	if err != nil || !updated || !p.validSession() {
		return IntakeRead{}, ErrUnproven
	}
	if err := tx.Commit(ctx); err != nil {
		return IntakeRead{}, ErrConsumptionUnconfirmed
	}
	// This query must run after a known successful commit and on that same
	// socket. The global durable flush boundary covers the nonce commit.
	return p.read(ctx)
}
