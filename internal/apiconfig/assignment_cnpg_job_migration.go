// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

type AssignmentCNPGJobMigrationDeliveryConfig struct {
	ApprovalKey  ed25519.PublicKey
	ReadDatabase dborderbridge.ReadNativeMigrationDatabaseOrder
	Journal      cnpgMigrationNetworkJournal
	ReadLease    dbordereffect.ReadCNPGMigrationLease
	ReadPrepare  func(context.Context, jobissuance.ReceiptLookup) (jobissuance.Receipt, error)
	Stage        *dbordereffect.CNPGMigrationOpenBaoStage
	WaitNetwork  WaitCNPGMigrationNetwork
	holder       *assignmentCNPGMigrationHolder
}

type WaitCNPGMigrationNetwork func(context.Context, dbordereffect.CNPGMigrationLeaseRequest, workloadfederation.JobMigrationWitness) error

type cnpgMigrationNetworkJournal interface {
	dbordereffect.CNPGMigrationLeaseJournal
	ConfirmIssuedWithNetworkIntent(context.Context, dbordereffect.CNPGMigrationLeaseRecord, uint32, json.RawMessage) (dbordereffect.CNPGMigrationLeaseRecord, error)
	ReadNetworkIntent(context.Context, string) (json.RawMessage, error)
	ListNetworkIntents(context.Context, string, int) ([]dbordereffect.CNPGMigrationNetworkRow, error)
}

const cnpgNetworkPolicyNamespace = "prt-cnpg"

// The persisted locators are public. The reconciler re-reads the private plan,
// exact admitted Pod, committed migration lease and database authority.
type cnpgMigrationNetworkIntent struct {
	Lease     dbordereffect.CNPGMigrationLeaseRequest
	Witness   workloadfederation.JobMigrationWitness
	AttemptID string
	Prepare   jobissuance.Receipt
}

func (i cnpgMigrationNetworkIntent) valid() bool {
	return validCNPGIngressMigration(i.Lease, i.Witness) && jwsv1.ValidJTI(i.AttemptID) &&
		workloaddelivery.ValidMaterialDigest(i.Prepare.Digest) && !i.Prepare.RecordedAt.IsZero()
}

func validCNPGIngressMigration(lease dbordereffect.CNPGMigrationLeaseRequest, witness workloadfederation.JobMigrationWitness) bool {
	job, pod, key := witness.Run, witness.Pod, lease.Key
	account := lease.Job.Address.AccountID
	return lease.Valid() && lease.Job.InstallationID == "iori-mvp" && key.Database.Namespace.Namespace == cnpgNetworkPolicyNamespace &&
		key.Database.Namespace.ClusterID == "iori-kind" && ids.IsValid(account, "acc") &&
		job.Key == lease.Job && job.Gate.Open && job.Gate.Scope.InstallationID == "iori-mvp" &&
		job.Gate.Scope.OwnerID == "native-jobs" && job.Gate.Scope.TargetID == "native-jobs" && job.Gate.Scope.Address == job.Key.Address &&
		job.Slot.ClusterID == "iori-kind" && job.Slot.Namespace == account && jwsv1.ValidJTI(job.Slot.NamespaceUID) &&
		job.JobUID == key.JobUID && pod.PodUID == key.PodUID && workloaddelivery.ValidConfigMapName(pod.PodName) &&
		jwsv1.ValidID(pod.ProfileID) && workloaddelivery.ValidMaterialDigest(pod.LaunchPlanDigest) &&
		workloaddelivery.ValidMaterialDigest(pod.MaterialDigest) && witness.Selection.Valid() &&
		witness.Selection.DecisionID == key.DecisionID && witness.Selection.ApprovalDigest == key.ApprovalDigest &&
		jwsv1.ValidJTI(witness.ServiceAccountUID) && jwsv1.ValidJTI(witness.AuditID) &&
		workloaddelivery.ValidMaterialDigest(witness.SpecDigest) && workloaddelivery.ValidMaterialDigest(witness.ImageDigest) &&
		workloaddelivery.ValidMaterialDigest(witness.TemplateDigest)
}

type cnpgMigrationIssuanceJournal struct {
	cnpgMigrationNetworkJournal
	handoff workloadfederation.JobMigrationHandoff
}

func (j cnpgMigrationIssuanceJournal) ConfirmIssued(ctx context.Context, record dbordereffect.CNPGMigrationLeaseRecord,
	oid uint32,
) (dbordereffect.CNPGMigrationLeaseRecord, error) {
	intent := cnpgMigrationNetworkIntent{Lease: record.Request, Witness: j.handoff.Witness, AttemptID: j.handoff.AttemptID, Prepare: j.handoff.Prepare}
	if !intent.valid() {
		return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return dbordereffect.CNPGMigrationLeaseRecord{}, dborderowner.ErrUnavailable
	}
	return j.ConfirmIssuedWithNetworkIntent(ctx, record, oid, raw)
}

// AssignmentCNPGJobMigrationDelivery binds existing scoped authorities to the
// native Job Prepare handler. It has no general secret-read route.
type AssignmentCNPGJobMigrationDelivery struct {
	config          AssignmentCNPGJobMigrationDeliveryConfig
	jobObservations *cnpgKindMigrationProjection
}

func NewAssignmentCNPGJobMigrationDelivery(cfg AssignmentCNPGJobMigrationDeliveryConfig) (*AssignmentCNPGJobMigrationDelivery, error) {
	if len(cfg.ApprovalKey) != ed25519.PublicKeySize || ([ed25519.PublicKeySize]byte)(cfg.ApprovalKey) == ([ed25519.PublicKeySize]byte{}) ||
		cfg.ReadDatabase == nil || cfg.holder == nil || cfg.Journal == nil || cfg.ReadLease == nil ||
		cfg.ReadPrepare == nil || cfg.Stage == nil || cfg.WaitNetwork == nil {
		return nil, dborderowner.ErrInvalid
	}
	cfg.ApprovalKey = bytes.Clone(cfg.ApprovalKey)
	return &AssignmentCNPGJobMigrationDelivery{config: cfg}, nil
}

// ForObserver is assigned to ResolvedJobDelivery.Migration for each reviewed
// Job scope. The approval and current Pod are independently re-read.
func (d *AssignmentCNPGJobMigrationDelivery) ForObserver(observer *workloadfederation.JobApprovalObserver) workloadfederation.DeliverJobMigration {
	if d == nil || d.config.ReadDatabase == nil || observer == nil {
		return nil
	}
	return func(ctx context.Context, handoff workloadfederation.JobMigrationHandoff) (workloadfederation.JobMigrationMaterial, error) {
		return d.deliver(ctx, observer, handoff)
	}
}

func (d *AssignmentCNPGJobMigrationDelivery) deliver(ctx context.Context, observer *workloadfederation.JobApprovalObserver,
	handoff workloadfederation.JobMigrationHandoff,
) (workloadfederation.JobMigrationMaterial, error) {
	var empty workloadfederation.JobMigrationMaterial
	ctx, cancel := context.WithDeadline(ctx, handoff.ValidUntil)
	defer cancel()
	broker, receipt, pod, err := d.migrationBroker(ctx, observer, handoff, false)
	if err != nil {
		return empty, err
	}
	journal := cnpgMigrationIssuanceJournal{cnpgMigrationNetworkJournal: d.config.Journal, handoff: handoff}
	coordinator, err := dbordereffect.NewCNPGMigrationHolderCoordinator(broker, journal, d.config.Stage, d.config.holder.issue(handoff))
	if err != nil {
		return empty, workloadfederation.ErrApprovalUnavailable
	}
	material, err := coordinator.Issue(ctx, receipt.Approval, receipt.Signature, pod)
	if err != nil {
		return empty, migrationDeliveryError(err)
	}
	lease := migrationLeaseRequest(material.Lease, receipt.Approval)
	if err := d.revokeDeniedMigration(ctx, lease, d.confirmNetworkLease(ctx, broker, receipt, pod, lease)); err != nil {
		return empty, err
	}
	if err := d.config.WaitNetwork(ctx, lease, handoff.Witness); err != nil {
		return empty, err
	}
	if err := d.revokeDeniedMigration(ctx, lease, d.confirmNetworkLease(ctx, broker, receipt, pod, lease)); err != nil {
		return empty, err
	}
	return workloadfederation.JobMigrationMaterial{DSN: material.DSN, CA: string(material.CA), ValidUntil: material.Identity.ValidUntil}, nil
}

// ConfirmNetwork reconstructs the lease from the currently admitted Job and
// reads the issued phase independently from the writer before allowing egress.
func (d *AssignmentCNPGJobMigrationDelivery) ConfirmNetwork(ctx context.Context, observer *workloadfederation.JobApprovalObserver,
	lease dbordereffect.CNPGMigrationLeaseRequest, handoff workloadfederation.JobMigrationHandoff,
) error {
	if d == nil || d.config.ReadLease == nil || observer == nil || ctx == nil || ctx.Err() != nil {
		return workloadfederation.ErrApprovalUnavailable
	}
	if !lease.Valid() || !time.Now().Before(lease.ExpiresAt) || !time.Now().Before(handoff.ValidUntil) {
		return workloadfederation.ErrApprovalDenied
	}
	ctx, cancel := context.WithDeadline(ctx, handoff.ValidUntil)
	defer cancel()
	broker, receipt, pod, err := d.migrationBroker(ctx, observer, handoff, true)
	if err != nil {
		return err
	}
	approval, witness := receipt.Approval, handoff.Witness
	if lease.Job != approval.Target.Job.Key || lease.Key.Database != approval.Target.Database ||
		lease.Key.DecisionID != approval.DecisionID || lease.Key.ApprovalDigest != witness.Selection.ApprovalDigest ||
		lease.Key.JobUID != witness.Run.JobUID || lease.Key.PodUID != pod.UID || !lease.ExpiresAt.Equal(approval.ExpiresAt) {
		return workloadfederation.ErrApprovalDenied
	}
	// Confirm the reconciler's whole lease before a definitive grant denial
	// is allowed to close it. A copied or incomplete policy cannot do so.
	if err := d.readIssuedMigration(ctx, lease); err != nil {
		return err
	}
	// The API call is read-only. Only an exact closure notification from the
	// authenticated controller can request the subsequent SQL transition.
	return d.confirmNetworkLease(ctx, broker, receipt, pod, lease)
}

// RevokeNetworkLease fences a lease after the network reconciler has
// confirmed withdrawal of the exact Pod, run or assignment. Its input is
// restricted to the reconciler's installed, authenticated policy.
func (d *AssignmentCNPGJobMigrationDelivery) RevokeNetworkLease(ctx context.Context, lease dbordereffect.CNPGMigrationLeaseRequest) error {
	if d == nil || d.config.ReadLease == nil || d.config.Journal == nil || ctx == nil || ctx.Err() != nil {
		return workloadfederation.ErrApprovalUnavailable
	}
	record, err := d.config.ReadLease(ctx, lease)
	if err != nil {
		return migrationDeliveryError(err)
	}
	if !record.Valid() || record.Request != lease {
		return workloadfederation.ErrApprovalDenied
	}
	switch record.Phase {
	case dbordereffect.CNPGMigrationClosing, dbordereffect.CNPGMigrationRetired:
		return nil
	case dbordereffect.CNPGMigrationIssued:
		return d.beginMigrationRevocation(ctx, lease)
	default:
		return workloadfederation.ErrApprovalDenied
	}
}

func (d *AssignmentCNPGJobMigrationDelivery) migrationBroker(ctx context.Context, observer *workloadfederation.JobApprovalObserver,
	handoff workloadfederation.JobMigrationHandoff, readPrepare bool,
) (*dbordereffect.CNPGMigrationBroker, dbordereffect.CNPGMigrationApprovalReceipt, dbordereffect.CNPGMigrationPod, error) {
	var none dbordereffect.CNPGMigrationApprovalReceipt
	var noPod dbordereffect.CNPGMigrationPod
	witness := handoff.Witness
	selection := witness.Selection
	var raw []byte
	var err error
	if readPrepare {
		raw, err = observer.ReadConfirmedMigrationApproval(ctx, handoff, selection.DecisionID, d.config.ReadPrepare)
	} else {
		raw, err = observer.ReadSignedMigrationApproval(ctx, handoff, selection.DecisionID)
	}
	if err != nil {
		return nil, none, noPod, err
	}
	receipt, err := dbordereffect.DecodeCNPGMigrationApprovalReceipt(selection, raw)
	if err != nil {
		return nil, none, noPod, workloadfederation.ErrApprovalDenied
	}
	job := dbordereffect.CNPGMigrationJob{Key: witness.Run.Key, Gate: witness.Run.Gate, SpecDigest: witness.SpecDigest,
		DefinitionDigest: witness.Run.DefinitionDigest, ImageDigest: witness.ImageDigest}
	if job != receipt.Approval.Target.Job {
		return nil, none, noPod, workloadfederation.ErrApprovalDenied
	}
	pod := dbordereffect.CNPGMigrationPod{Name: witness.Pod.PodName, UID: witness.Pod.PodUID}
	readJob := func(ctx context.Context, key jobledger.Key, requested dbordereffect.CNPGMigrationPod) (dbordereffect.CNPGMigrationJobWitness, error) {
		var empty dbordereffect.CNPGMigrationJobWitness
		if key != job.Key || pod != requested {
			return empty, dborderowner.ErrDenied
		}
		if err := confirmMigrationHandoff(ctx, observer, handoff); err != nil {
			return empty, err
		}
		return dbordereffect.CNPGMigrationJobWitness{Run: witness.Run, Pod: pod, ServiceAccountUID: witness.ServiceAccountUID,
			PodAuditID: witness.AuditID, ImageDigest: witness.ImageDigest, AdmittedTemplateDigest: witness.TemplateDigest,
			ValidUntil: handoff.ValidUntil}, nil
	}
	verify, err := dbordereffect.NewCNPGMigrationVerifier(d.config.ApprovalKey,
		func(ctx context.Context, subject string, key jobledger.Key, order dborderowner.EffectOrder, version string) (dbordereffect.CNPGMigrationState, error) {
			var empty dbordereffect.CNPGMigrationState
			if key != job.Key {
				return empty, dborderowner.ErrDenied
			}
			fact, err := d.config.ReadDatabase(ctx, subject, order, version)
			if err != nil {
				return empty, err
			}
			return cnpgMigrationState(order, version, job, fact)
		})
	if err != nil {
		return nil, none, noPod, workloadfederation.ErrApprovalUnavailable
	}
	broker, err := dbordereffect.NewCNPGMigrationAuthorizer(verify, readJob)
	if err != nil {
		return nil, none, noPod, workloadfederation.ErrApprovalUnavailable
	}
	return broker, receipt, pod, nil
}

func confirmMigrationHandoff(ctx context.Context, observer *workloadfederation.JobApprovalObserver, handoff workloadfederation.JobMigrationHandoff) error {
	err := observer.ConfirmMigrationHandoff(ctx, handoff)
	switch {
	case errors.Is(err, workloadfederation.ErrApprovalDenied):
		return dborderowner.ErrDenied
	case err != nil:
		return dborderowner.ErrUnavailable
	default:
		return nil
	}
}

func (d *AssignmentCNPGJobMigrationDelivery) confirmNetworkLease(ctx context.Context, broker *dbordereffect.CNPGMigrationBroker,
	receipt dbordereffect.CNPGMigrationApprovalReceipt, pod dbordereffect.CNPGMigrationPod, lease dbordereffect.CNPGMigrationLeaseRequest,
) error {
	key, err := broker.Prepare(ctx, receipt.Approval, receipt.Signature, pod)
	if err != nil {
		return migrationDeliveryError(err)
	}
	if migrationLeaseRequest(key, receipt.Approval) != lease || !time.Now().Before(lease.ExpiresAt) {
		return workloadfederation.ErrApprovalDenied
	}
	return d.readIssuedMigration(ctx, lease)
}

func (d *AssignmentCNPGJobMigrationDelivery) readIssuedMigration(ctx context.Context, lease dbordereffect.CNPGMigrationLeaseRequest) error {
	record, err := d.config.ReadLease(ctx, lease)
	if err != nil {
		return migrationDeliveryError(err)
	}
	if !record.Valid() || record.Request != lease || record.Phase != dbordereffect.CNPGMigrationIssued ||
		!time.Now().Before(lease.ExpiresAt) {
		return workloadfederation.ErrApprovalDenied
	}
	if ctx.Err() != nil {
		return workloadfederation.ErrApprovalUnavailable
	}
	return nil
}

func (d *AssignmentCNPGJobMigrationDelivery) revokeDeniedMigration(ctx context.Context, lease dbordereffect.CNPGMigrationLeaseRequest, err error) error {
	if errors.Is(err, workloadfederation.ErrApprovalDenied) {
		// Stop new issuance even when this Prepare cannot wait for drain.
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		if closeErr := d.beginMigrationRevocation(cleanup, lease); closeErr != nil {
			return closeErr
		}
	}
	return err
}

func (d *AssignmentCNPGJobMigrationDelivery) beginMigrationRevocation(ctx context.Context, lease dbordereffect.CNPGMigrationLeaseRequest) error {
	record, err := d.config.Journal.BeginRevoke(ctx, lease)
	if err != nil {
		return migrationDeliveryError(err)
	}
	if !record.Valid() || record.Request != lease ||
		(record.Phase != dbordereffect.CNPGMigrationClosing && record.Phase != dbordereffect.CNPGMigrationRetired) {
		return workloadfederation.ErrApprovalUnavailable
	}
	return nil
}

func migrationLeaseRequest(key dbordereffect.CNPGMigrationLeaseKey, approval dbordereffect.CNPGMigrationApproval) dbordereffect.CNPGMigrationLeaseRequest {
	return dbordereffect.CNPGMigrationLeaseRequest{Key: key, Job: approval.Target.Job.Key,
		ExpiresAt: approval.ExpiresAt.UTC().Truncate(time.Microsecond)}
}

func migrationDeliveryError(err error) error {
	if errors.Is(err, dborderowner.ErrDenied) || errors.Is(err, dborderowner.ErrNotFound) {
		return workloadfederation.ErrApprovalDenied
	}
	return workloadfederation.ErrApprovalUnavailable
}
