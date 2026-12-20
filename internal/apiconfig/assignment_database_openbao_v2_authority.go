// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type assignmentOpenBaoV2Authority struct {
	directory     ownerhttp.Config
	grant         ed25519.PrivateKey
	lease         ed25519.PrivateKey
	auditEpoch    string
	installation  string
	writerUID     string
	readWriterUID func(context.Context) (string, error)
	server        [sha256.Size]byte
	verify        func(context.Context, kindidentity.DatabaseCurrentBindingTarget, kindidentity.DatabaseCurrentBindingPurpose,
		kindidentity.DatabaseEnrollmentConfirmation) error
}

type assignmentOpenBaoV2OrderProof struct {
	writer     string
	assignment kindidentity.DatabaseEnrollmentConfirmation
}

func (s assignmentOpenBaoV2Authority) authorize(ctx context.Context, request assignmentOpenBaoV2GrantRequest) (assignmentOpenBaoV2Grant, error) {
	var none assignmentOpenBaoV2Grant
	target := request.Target
	if !request.valid() || !s.allows(target) {
		return none, dborderowner.ErrDenied
	}
	read, err := s.orderReader(request.Receipt, target)
	if err != nil {
		return none, err
	}
	before, err := read(ctx)
	if err != nil {
		return none, err
	}
	ctx, cancel := context.WithDeadline(ctx, before.assignment.ValidUntil)
	defer cancel()
	if err := s.verify(ctx, target, request.Purpose, before.assignment); err != nil {
		return none, err
	}
	current, err := read(ctx)
	now := time.Now().UTC()
	if err != nil || ctx.Err() != nil || !sameAssignmentOpenBaoV2OrderProof(before, current) {
		return none, dborderowner.ErrUnavailable
	}
	until := earliestAssignmentOpenBaoV2Time(ctx, before.assignment.ValidUntil, current.assignment.ValidUntil, now.Add(dborderowner.DatabaseProviderProbeLifetime))
	if !now.Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	digest := assignmentOpenBaoV2ProofDigest(current.assignment)
	if digest == ([sha256.Size]byte{}) {
		return none, dborderowner.ErrUnavailable
	}
	grant := assignmentOpenBaoV2Grant{Request: request, WriterSessionID: current.writer, AssignmentSHA256: digest, IssuedAt: now, ExpiresAt: until}
	body, err := grant.body()
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	grant.Proof = ed25519.Sign(s.grant, body)
	return grant, nil
}

func (s assignmentOpenBaoV2Authority) revalidate(ctx context.Context, grant assignmentOpenBaoV2Grant) (assignmentOpenBaoV2GrantAcknowledgment, error) {
	var none assignmentOpenBaoV2GrantAcknowledgment
	request := grant.Request
	if !s.allows(request.Target) || !grant.verify(s.grant.Public().(ed25519.PublicKey), time.Now()) {
		return none, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, grant.ExpiresAt)
	defer cancel()
	read, err := s.orderReader(request.Receipt, request.Target)
	if err != nil {
		return none, err
	}
	current, err := read(ctx)
	if err != nil || ctx.Err() != nil || current.writer != grant.WriterSessionID ||
		assignmentOpenBaoV2ProofDigest(current.assignment) != grant.AssignmentSHA256 {
		return none, dborderowner.ErrUnavailable
	}
	if err := s.verify(ctx, request.Target, request.Purpose, current.assignment); err != nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	after, err := read(ctx)
	if err != nil || ctx.Err() != nil || !sameAssignmentOpenBaoV2OrderProof(current, after) {
		return none, dborderowner.ErrUnavailable
	}
	return assignmentOpenBaoV2GrantAcknowledgment{ID: request.ID}, nil
}

func assignmentOpenBaoV2ProofDigest(assignment kindidentity.DatabaseEnrollmentConfirmation) [sha256.Size]byte {
	raw, err := json.Marshal(databaseEnrollmentReportAuthorization(assignment))
	if err != nil {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(append([]byte("iori/database/openbao/current-binding-authority/v2\x00"), raw...))
}

func (s assignmentOpenBaoV2Authority) orderReader(receipt kindidentity.DatabaseEnrollmentReceipt,
	target kindidentity.DatabaseCurrentBindingTarget,
) (func(context.Context) (assignmentOpenBaoV2OrderProof, error), error) {
	key := target.Order.Key
	initial, err := kindidentity.NewBaoDatabaseInitialBindingClient(receipt, s.directory, target.ServerSPKI, databaseOpenBaoOrigin,
		target.Vault.KVMount+"/data/orders")
	if err != nil {
		return nil, err
	}
	publication, err := kindidentity.NewBaoDatabasePublicationDecisionConfirmationClient(key.Scope, s.directory, target.Order.DecisionID)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (assignmentOpenBaoV2OrderProof, error) {
		var none assignmentOpenBaoV2OrderProof
		if fact, err := initial(ctx, key); err == nil {
			if !matchesAssignmentOpenBaoV2Initial(fact, target) {
				return none, dborderowner.ErrDenied
			}
			return assignmentOpenBaoV2OrderProof{writer: fact.WriterSessionID, assignment: fact.Assignment}, nil
		}
		fact, err := publication(ctx, key)
		if err != nil || ctx.Err() != nil {
			return none, dborderowner.ErrUnavailable
		}
		p := fact.Publication
		if p.Key != key || p.AttemptID != target.Order.AttemptID || fact.DecisionID != target.Order.DecisionID ||
			p.Binding != target.Binding || p.Vault != target.Vault || p.Enrollment != target.Enrollment || fact.ServerSPKISHA256 != target.ServerSPKI {
			return none, dborderowner.ErrDenied
		}
		writer := fact.Assignment.WriterSessionID
		fact.Assignment.WriterSessionID = ""
		return assignmentOpenBaoV2OrderProof{writer: writer, assignment: fact.Assignment}, nil
	}, nil
}

func sameAssignmentOpenBaoV2OrderProof(first, second assignmentOpenBaoV2OrderProof) bool {
	return jwsv1.ValidJTI(first.writer) && first.writer == second.writer &&
		databaseEnrollmentReportAuthorization(first.assignment) == databaseEnrollmentReportAuthorization(second.assignment)
}

func (s assignmentOpenBaoV2Authority) signLease(ctx context.Context, request assignmentOpenBaoV2LeaseRequest) (
	assignmentOpenBaoV2LeaseReply, error,
) {
	var none assignmentOpenBaoV2LeaseReply
	query, receipt := request.Query, request.Receipt
	claim, source := query.Claim, query.Source
	order := claim.Request.Intent.Order
	target := kindidentity.DatabaseCurrentBindingTarget{Order: order, Vault: claim.Target.Vault, Binding: claim.Target.Binding,
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: receipt.Generation, NamespaceID: receipt.NamespaceID, MountAccessor: receipt.BindingAccessor},
		ServerSPKI: request.Server}
	if !jwsv1.ValidJTI(request.Nonce) || !jwsv1.ValidJTI(claim.Request.RequestID) || claim.Request.Intent.Operation != dborderowner.CreateBinding ||
		claim.Request.Intent.Principal != assignmentOpenBaoBrokerPrincipal ||
		source.DeviceID != assignmentOpenBaoAuditDevice || source.DeviceEpoch != s.auditEpoch || source.Vault != target.Vault ||
		source.NamespaceID != receipt.NamespaceID || source.MountAccessor != receipt.BindingAccessor || !s.allows(target) {
		return none, dborderowner.ErrDenied
	}
	if !s.writerPhysicalIdentity(ctx, claim.Request.Intent.PrincipalUID) {
		return none, dborderowner.ErrDenied
	}
	if _, err := kindidentity.ValidateDatabaseCurrentBindingTarget(target, kindidentity.DatabaseCurrentBindingValues); err != nil {
		return none, err
	}
	read, err := kindidentity.NewBaoDatabaseInitialBindingClient(receipt, s.directory, request.Server, target.Vault.Origin,
		target.Vault.KVMount+"/data/orders")
	if err != nil {
		return none, err
	}
	before, err := read(ctx, order.Key)
	if err != nil || !matchesAssignmentOpenBaoV2Initial(before, target) {
		return none, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, before.Assignment.ValidUntil)
	defer cancel()
	observed, err := kindidentity.VerifyInstalledDatabaseV2InitialBinding(ctx, target, read)
	if err != nil || observed.Enrollment != before.Enrollment {
		return none, dborderowner.ErrUnavailable
	}
	last, err := read(ctx, order.Key)
	if err != nil || last.Enrollment != before.Enrollment || last.WriterSessionID != before.WriterSessionID ||
		databaseEnrollmentReportAuthorization(last.Assignment) != databaseEnrollmentReportAuthorization(before.Assignment) {
		return none, dborderowner.ErrUnavailable
	}
	now := time.Now().UTC()
	until := earliestAssignmentOpenBaoV2Time(ctx, before.Assignment.ValidUntil, last.Assignment.ValidUntil)
	if !s.writerPhysicalIdentity(ctx, claim.Request.Intent.PrincipalUID) || ctx.Err() != nil || !time.Now().Before(until) {
		return none, dborderowner.ErrUnavailable
	}
	lease := dbordereffect.OpenBaoBindingEnrollmentLease{Query: query, Generation: receipt.Generation, ServerSPKISHA256: request.Server,
		Role: observed.Role, Policy: observed.Policy, IssuedAt: now, ValidUntil: until}
	body, err := dbordereffect.OpenBaoBindingEnrollmentLeaseProofBody(lease)
	if err != nil {
		return none, dborderowner.ErrDenied
	}
	return assignmentOpenBaoV2LeaseReply{Nonce: request.Nonce, Lease: lease, Proof: ed25519.Sign(s.lease, body)}, nil
}

func (s assignmentOpenBaoV2Authority) writerPhysicalIdentity(ctx context.Context, uid string) bool {
	if s.readWriterUID == nil {
		return jwsv1.ValidJTI(uid) && uid == s.writerUID
	}
	current, err := s.readWriterUID(ctx)
	return err == nil && jwsv1.ValidJTI(current) && current == uid
}

func (s assignmentOpenBaoV2Authority) allows(target kindidentity.DatabaseCurrentBindingTarget) bool {
	return target.Order.Key.Scope.InstallationID == s.installation && target.ServerSPKI == s.server &&
		target.Vault.Origin == databaseOpenBaoOrigin
}

func matchesAssignmentOpenBaoV2Initial(fact kindidentity.DatabaseInitialBindingConfirmation, target kindidentity.DatabaseCurrentBindingTarget) bool {
	entry := fact.Enrollment
	return entry.Order.Key == target.Order.Key && entry.Order.AttemptID == target.Order.AttemptID && entry.Order.DecisionID == target.Order.DecisionID &&
		entry.Binding == target.Binding && entry.Vault == target.Vault && entry.OpenBao == target.Enrollment
}

func earliestAssignmentOpenBaoV2Time(ctx context.Context, times ...time.Time) time.Time {
	until, _ := ctx.Deadline()
	for _, candidate := range times {
		if until.IsZero() || candidate.Before(until) {
			until = candidate
		}
	}
	return until.UTC()
}
