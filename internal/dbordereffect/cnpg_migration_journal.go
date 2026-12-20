// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// CNPGMigrationLeaseKey is the persistent identity of one accepted decision for
// an exact physical database and approved Job and Pod. It carries no password.
type CNPGMigrationLeaseKey struct {
	Database                                CNPGMigrationDatabase
	DecisionID, ApprovalDigest, LeaseDigest string
	JobUID, PodUID, Login                   string
}

type CNPGMigrationLeaseRequest struct {
	Key       CNPGMigrationLeaseKey
	Job       jobledger.Key
	ExpiresAt time.Time
}

// Valid checks the durable coordinates independently of the lease's live
// state. Historical and expired requests remain valid retirement inputs.
func (q CNPGMigrationLeaseRequest) Valid() bool {
	key, db, job := q.Key, q.Key.Database, q.Job
	scope, address := db.Order.Key.Scope, job.Address
	provider := scope.Address
	return db.valid() && job.InstallationID == scope.InstallationID && address.AccountID == provider.AccountID &&
		address.ProjectID == provider.ProjectID && address.ApplicationID == provider.ApplicationID &&
		jwsv1.ValidEnvironmentID(address.EnvironmentID) && dnsLabel.MatchString(job.ComponentID) && jwsv1.ValidID(job.RunKey) &&
		distinctMaterialUIDs(key.DecisionID, key.JobUID, key.PodUID) &&
		workloaddelivery.ValidMaterialDigest(key.ApprovalDigest) && workloaddelivery.ValidMaterialDigest(key.LeaseDigest) &&
		key.Login != "" && key.Login == cnpgMigrationLogin(job, db.Resources) &&
		q.ExpiresAt.Unix() > 0 && q.ExpiresAt.Location() == time.UTC && q.ExpiresAt.Nanosecond()%1000 == 0
}

type CNPGMigrationLeasePhase string

const (
	CNPGMigrationReserved CNPGMigrationLeasePhase = "reserved"
	CNPGMigrationIssued   CNPGMigrationLeasePhase = "issued"
	CNPGMigrationClosing  CNPGMigrationLeasePhase = "closing"
	CNPGMigrationRetired  CNPGMigrationLeasePhase = "retired"

	CNPGMigrationReconcileLimit = 32
)

// CNPGMigrationLeaseRecord carries the version assigned by the control
// journal. LoginOID can be zero if closure raced a first dispatch.
type CNPGMigrationLeaseRecord struct {
	Request  CNPGMigrationLeaseRequest
	Version  int64
	Phase    CNPGMigrationLeasePhase
	LoginOID uint32
}

// ReadCNPGMigrationLease confirms an exact immutable lease request in the WAL
// journal. It does not reserve or change a lease.
type ReadCNPGMigrationLease func(context.Context, CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error)

func (r CNPGMigrationLeaseRecord) Valid() bool {
	if !r.Request.Valid() || r.Version <= 0 {
		return false
	}
	switch r.Phase {
	case CNPGMigrationReserved:
		return r.LoginOID == 0
	case CNPGMigrationIssued:
		return r.LoginOID != 0
	case CNPGMigrationClosing, CNPGMigrationRetired:
		return true
	default:
		return false
	}
}

// CNPGMigrationLeaseJournal keeps permanent, WAL-confirmed decision state.
// Reserve returns the exact open row without changing its expiry. The same
// decision or login at different coordinates is denied. ConfirmIssued checks
// the supplied version, records one exact login OID and confirms the phase is
// still open and unexpired. Confirming an issued row preserves its version.
// BeginRevoke irreversibly closes the exact row and accepts an exact retry.
// FinishRevoke uses the closing version after tenant SQL and OpenBao cleanup.
// FindRevocable returns at most limit expired or closing requests.
type CNPGMigrationLeaseJournal interface {
	Reserve(context.Context, CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error)
	ConfirmIssued(context.Context, CNPGMigrationLeaseRecord, uint32) (CNPGMigrationLeaseRecord, error)
	BeginRevoke(context.Context, CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error)
	FinishRevoke(context.Context, CNPGMigrationLeaseRecord) error
	FindRevocable(context.Context, int) ([]CNPGMigrationLeaseRequest, error)
}
