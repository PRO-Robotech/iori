// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const DatabaseMigrationPublicationReadPath = "/internal/iori/v1/database-migration-read"

// DatabaseMigrationReadSelector contains only the exact order and human
// registration coordinates. The credential holder includes the durable lease.
type DatabaseMigrationReadSelector struct {
	AttemptID         string                                   `json:"attemptId"`
	Subject           string                                   `json:"subject"`
	RegisteredVersion string                                   `json:"registeredVersion"`
	Lease             *dbordereffect.CNPGMigrationLeaseRequest `json:"lease,omitempty"`
}

func (q DatabasePublicationReadRequest) MigrationOrder() dborderowner.EffectOrder {
	if q.Migration == nil {
		return dborderowner.EffectOrder{}
	}
	return dborderowner.EffectOrder{Key: q.Key, AttemptID: q.Migration.AttemptID, DecisionID: q.DecisionID}
}

func (s DatabaseMigrationReadSelector) valid(q DatabasePublicationReadRequest, now time.Time) bool {
	user, human := strings.CutPrefix(s.Subject, "user:")
	registered, validVersion := databaseidentity.RegistrationTime(s.RegisteredVersion)
	if !jwsv1.ValidJTI(s.AttemptID) || !jwsv1.ValidJTI(q.DecisionID) || !human || !ids.IsValid(user, "usr") ||
		!validVersion || registered.After(now) {
		return false
	}
	return s.Lease == nil || (s.Lease.Valid() && s.Lease.Key.Database.Order == q.MigrationOrder() &&
		s.Lease.Key.Database.RegisteredVersion == s.RegisteredVersion && !q.Deadline.After(s.Lease.ExpiresAt))
}

func (r DatabasePublicationReadRequest) matches(q DatabasePublicationReadRequest) bool {
	if r.Migration == nil || q.Migration == nil {
		return r == q
	}
	found, expected := *r.Migration, *q.Migration
	r.Migration, q.Migration = nil, nil
	if found.Lease == nil || expected.Lease == nil {
		return r == q && found == expected
	}
	foundLease, expectedLease := *found.Lease, *expected.Lease
	found.Lease, expected.Lease = nil, nil
	return r == q && found == expected && foundLease == expectedLease
}

type DatabaseMigrationReadObservation struct {
	Fact       *dborderbridge.NativeMigrationDatabaseObservation `json:"fact,omitempty"`
	Denied     bool                                              `json:"denied,omitempty"`
	Assignment DatabaseEnrollmentConfirmation                    `json:"assignment"`
}

func (o DatabaseMigrationReadObservation) confirm(q DatabasePublicationReadRequest, now time.Time) (DatabaseEnrollmentConfirmation, bool) {
	fact, seen := o.Fact, o.Assignment
	scope := q.Key.Scope
	if q.Migration == nil || seen.WriterSessionID != "" || !seen.ValidEnrollment(scope, seen.EnrollmentGeneration, q.StartedAt, now) ||
		seen.ValidUntil.After(q.Deadline) {
		return DatabaseEnrollmentConfirmation{}, false
	}
	if o.Denied {
		return seen, fact == nil
	}
	if fact == nil {
		return DatabaseEnrollmentConfirmation{}, false
	}
	db, namespace := fact.Database, fact.Database.Namespace
	if !db.Valid() || db.Order != q.MigrationOrder() || db.RegisteredVersion != q.Migration.RegisteredVersion ||
		namespace.ClusterID != "iori-kind" || namespace.Namespace != "prt-cnpg" || !workloaddelivery.ValidMaterialDigest(fact.ServerLeafDERSHA256) ||
		fact.ObservedAt.Before(q.StartedAt) || !dborderstatus.FreshWindow(fact.ObservedAt, now, fact.FreshUntil) ||
		fact.FreshUntil.After(q.Deadline) || fact.ValidUntil.Before(fact.FreshUntil) ||
		(q.Migration.Lease != nil && db != q.Migration.Lease.Key.Database) || !seen.ObservedAt.Equal(fact.ObservedAt) ||
		!seen.ValidUntil.Equal(fact.FreshUntil) {
		return DatabaseEnrollmentConfirmation{}, false
	}
	return seen, true
}

// DatabaseMigrationReadPacket supplies the human permit only for the
// credential holder. The API authenticates it before storing the selector.
type DatabaseMigrationReadPacket struct {
	Request DatabasePublicationReadRequest              `json:"request"`
	Permit  *dbordereffect.CNPGMigrationApprovalReceipt `json:"permit,omitempty"`
}

func DecodeDatabaseMigrationReadPacket(raw []byte, packet *DatabaseMigrationReadPacket) bool {
	return len(raw) <= DatabasePublicationReadLimit && decodeBaoDatabaseControllerPacket(raw, packet)
}

func ReadDatabaseMigrationPublication(ctx context.Context, client *ownerhttp.Client, order dborderowner.EffectOrder,
	subject, version string, lease *dbordereffect.CNPGMigrationLeaseRequest, permit *dbordereffect.CNPGMigrationApprovalReceipt,
) (dborderbridge.NativeMigrationDatabaseObservation, error) {
	var empty dborderbridge.NativeMigrationDatabaseObservation
	if ctx == nil || ctx.Err() != nil || client == nil || (lease == nil) != (permit == nil) {
		return empty, dborderowner.ErrUnavailable
	}
	started := time.Now().UTC()
	deadline := started.Add(dborderowner.DatabaseProviderProbeLifetime)
	if lease != nil && lease.ExpiresAt.Before(deadline) {
		deadline = lease.ExpiresAt
	}
	ctx, stop := context.WithDeadline(ctx, deadline)
	defer stop()
	deadline, _ = ctx.Deadline()
	nonce, err := uuid.NewRandom()
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	request := DatabasePublicationReadRequest{Version: 1, Nonce: nonce.String(), Kind: "migration", Key: order.Key,
		DecisionID: order.DecisionID, StartedAt: started, Deadline: deadline.UTC(),
		Migration: &DatabaseMigrationReadSelector{AttemptID: order.AttemptID, Subject: subject, RegisteredVersion: version, Lease: lease}}
	if !request.Valid(time.Now()) {
		return empty, dborderowner.ErrDenied
	}
	wire, err := json.Marshal(DatabaseMigrationReadPacket{Request: request, Permit: permit})
	if err != nil || len(wire) > DatabasePublicationReadLimit {
		return empty, dborderowner.ErrInvalid
	}
	result, err := awaitDatabasePublicationReply(ctx, client, request, wire)
	if err != nil {
		return empty, err
	}
	if result.Migration == nil {
		return empty, dborderowner.ErrUnavailable
	}
	if result.Migration.Denied {
		return empty, dborderowner.ErrDenied
	}
	return *result.Migration.Fact, nil
}
