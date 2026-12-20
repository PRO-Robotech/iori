// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	databaseEnrollmentReportRetention = time.Minute
	databaseEnrollmentReportLimit     = 256
)

// DatabaseEnrollmentReportReadback comes from an independent, live read of
// OpenBao, the active assignment and WAL. The observer supplies the serving
// key and issuing key from its authenticated OpenBao reads.
type DatabaseEnrollmentReportReadback struct {
	Receipt                 kindidentity.DatabaseEnrollmentReceipt
	OpenBaoServerSPKISHA256 [sha256.Size]byte
	IssuerSPKISHA256        [sha256.Size]byte
	Assignment              kindidentity.DatabaseEnrollmentConfirmation
}

// DatabaseEnrollmentReportObserver uses only selectors. It reconstructs the
// receipt from OpenBao, verifies the current incarnation and completes the
// assignment and WAL reads during the call before recording ObservedAt.
type DatabaseEnrollmentReportObserver func(context.Context, dborderowner.Scope, string) (DatabaseEnrollmentReportReadback, error)

// DatabaseEnrollmentReports remembers a bounded set of verified, public pins.
// Every writer read corroborates a reported pin against the live observer.
type DatabaseEnrollmentReports struct {
	installation string
	version      int
	observe      DatabaseEnrollmentReportObserver
	readWitness  func(context.Context, dborderowner.Scope, string) ([]byte, error)
	mu           sync.Mutex
	pins         map[dborderowner.Scope]databaseEnrollmentReportPin
}

type databaseEnrollmentReportPin struct {
	version         int
	generation      string
	receipt         [sha256.Size]byte
	serverSPKI      [sha256.Size]byte
	assignment      kindidentity.DatabaseEnrollmentConfirmation
	foundationAudit kindidentity.BaoDatabaseFoundationAuditWitness
	observedAt      time.Time
	expiresAt       time.Time
	revoked         bool
}

func NewDatabaseEnrollmentReports(installation string, observe DatabaseEnrollmentReportObserver) (*DatabaseEnrollmentReports, error) {
	return newDatabaseEnrollmentReports(installation, observe, 1)
}

func newDatabaseEnrollmentReports(installation string, observe DatabaseEnrollmentReportObserver, version int) (*DatabaseEnrollmentReports, error) {
	if version == 0 {
		version = 1
	}
	if !jwsv1.ValidID(installation) || observe == nil || (version != 1 && version != kindidentity.DatabaseEnrollmentKubernetesVersion) {
		return nil, dborderowner.ErrInvalid
	}
	return &DatabaseEnrollmentReports{installation: installation, version: version, observe: observe, pins: make(map[dborderowner.Scope]databaseEnrollmentReportPin)}, nil
}

// Report validates a request already authorized by the installation directory.
// Scope and generation only select the independent evidence for verification.
func (s *DatabaseEnrollmentReports) Report(ctx context.Context, request kindidentity.BaoDatabaseEnrollmentReportRequest, started time.Time,
) (kindidentity.BaoDatabaseEnrollmentReportResponse, error) {
	var none kindidentity.BaoDatabaseEnrollmentReportResponse
	now := time.Now()
	if s == nil || s.observe == nil || ctx == nil || ctx.Err() != nil || started.IsZero() || now.Before(started) ||
		!now.Before(started.Add(dborderowner.DatabaseProviderProbeLifetime)) {
		return none, dborderowner.ErrUnavailable
	}
	if !request.Valid(now) {
		return none, dborderowner.ErrInvalid
	}
	scope, generation := request.Receipt.Scope, request.Receipt.Generation
	if scope.InstallationID != s.installation || request.Version != s.version {
		return none, dborderowner.ErrDenied
	}
	if request.Version == kindidentity.DatabaseEnrollmentKubernetesVersion && !request.FoundationAudit.Available {
		s.revokeFoundationAudit(request)
		return none, dborderowner.ErrUnavailable
	}
	deadline := request.Assignment.ValidUntil
	if until := started.Add(dborderowner.DatabaseProviderProbeLifetime); until.Before(deadline) {
		deadline = until
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	s.mu.Lock()
	previous, hadPrevious := s.pins[scope]
	s.mu.Unlock()
	readStarted := time.Now()
	readback, digest, err := s.readCurrent(ctx, scope, generation)
	if err != nil {
		return none, err
	}
	if readback.OpenBaoServerSPKISHA256 != request.OpenBaoServerSPKISHA256 || readback.Receipt.IssuerSPKI != request.Receipt.IssuerSPKI {
		return none, dborderowner.ErrDenied
	}
	reply := kindidentity.BaoDatabaseEnrollmentReportResponse{Request: request, Observation: kindidentity.BaoDatabaseEnrollmentReportObservation{
		ReceiptSHA256: digest, OpenBaoServerSPKISHA256: readback.OpenBaoServerSPKISHA256,
		IssuerSPKISHA256: readback.IssuerSPKISHA256, Assignment: readback.Assignment}}
	observation := databaseEnrollmentReportAuthorization(readback.Assignment)

	s.mu.Lock()
	defer s.mu.Unlock()
	now = time.Now()
	if ctx.Err() != nil || !now.Before(deadline) || !reply.Valid(request, readStarted, now) {
		return none, dborderowner.ErrUnavailable
	}
	for key, pin := range s.pins {
		if !now.Before(pin.expiresAt) {
			delete(s.pins, key)
		}
	}
	current, found := s.pins[scope]
	if found && current.generation == generation && (current.receipt != digest || current.serverSPKI != readback.OpenBaoServerSPKISHA256) {
		return none, dborderowner.ErrDenied
	}
	// A slower observer must never restore an older assignment, generation
	// or WAL decision after a concurrent refresh or revocation.
	next := databaseEnrollmentReportPin{
		version: request.Version, generation: generation, receipt: digest, serverSPKI: readback.OpenBaoServerSPKISHA256,
		assignment: observation, foundationAudit: request.FoundationAudit, observedAt: readback.Assignment.ObservedAt,
		expiresAt: now.Add(databaseEnrollmentReportRetention),
	}
	if found && current.version == kindidentity.DatabaseEnrollmentKubernetesVersion && current.sameAuthorization(next) &&
		(next.foundationAudit.ObservedAt.Before(current.foundationAudit.ObservedAt) ||
			(next.foundationAudit.ObservedAt.Equal(current.foundationAudit.ObservedAt) ||
				next.foundationAudit.ReportNonce == current.foundationAudit.ReportNonce) && next.foundationAudit != current.foundationAudit) {
		return none, dborderowner.ErrUnavailable
	}
	if found && (!hadPrevious || previous != current) {
		if current.revoked || current.observedAt.After(next.observedAt) ||
			current.observedAt.Equal(next.observedAt) && !current.sameAuthorization(next) {
			return none, dborderowner.ErrUnavailable
		}
	}
	if !found && len(s.pins) >= databaseEnrollmentReportLimit {
		return none, dborderowner.ErrUnavailable
	}
	s.pins[scope] = next
	return reply, nil
}

// Read rechecks the stored receipt digest, the provider pin and the current
// assignment before the native writer can use the public enrollment facts.
func (s *DatabaseEnrollmentReports) Read(ctx context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentReportReadback, error) {
	var none DatabaseEnrollmentReportReadback
	if s == nil || s.observe == nil || ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	if scope.InstallationID != s.installation || !dborderbridge.ValidNativePublicationScope(scope) || !jwsv1.ValidJTI(generation) {
		return none, dborderowner.ErrDenied
	}
	if s.readWitness != nil {
		return s.readSubmittedWitness(ctx, scope, generation)
	}
	s.mu.Lock()
	pin, found := s.pins[scope]
	s.mu.Unlock()
	if !found || pin.generation != generation || !pin.available(time.Now()) {
		return none, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	readback, digest, err := s.readCurrent(ctx, scope, generation)
	if err != nil {
		if errors.Is(err, dborderowner.ErrDenied) {
			s.revoke(scope, pin)
		}
		return none, err
	}
	if digest != pin.receipt || readback.OpenBaoServerSPKISHA256 != pin.serverSPKI ||
		databaseEnrollmentReportAuthorization(readback.Assignment) != pin.assignment {
		s.revoke(scope, pin)
		return none, dborderowner.ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, found := s.pins[scope]
	now := time.Now()
	if !found || !current.available(now) || !now.Before(readback.Assignment.ValidUntil) || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	// An identical report can refresh retention during this read.
	if !current.sameAuthorization(pin) {
		return none, dborderowner.ErrUnavailable
	}
	return readback, nil
}

// ConfirmFoundationAudit provides the last independently accepted platform
// witness for the current provider. Reads never renew the audit lease.
func (s *DatabaseEnrollmentReports) ConfirmFoundationAudit(ctx context.Context, query dbordereffect.OpenBaoProviderEnrollmentQuery,
	digest [sha256.Size]byte, assignment kindidentity.DatabaseEnrollmentConfirmation,
) (kindidentity.BaoDatabaseFoundationAuditWitness, error) {
	var none kindidentity.BaoDatabaseFoundationAuditWitness
	if s == nil || ctx == nil || ctx.Err() != nil || query.Scope.InstallationID != s.installation {
		return none, dborderowner.ErrUnavailable
	}
	if s.readWitness != nil {
		if !assignment.ValidEnrollment(query.Scope, query.Generation, assignment.ObservedAt, time.Now()) {
			return none, dborderowner.ErrUnavailable
		}
		ctx, stop := context.WithDeadline(ctx, assignment.ValidUntil)
		defer stop()
		witness, err := s.submittedWitness(ctx, query.Scope, query.Generation)
		if err != nil || ctx.Err() != nil || !witness.ValidForProvider(query, digest, assignment, time.Now()) {
			return none, dborderowner.ErrUnavailable
		}
		return witness, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	pin, found := s.pins[query.Scope]
	if !found || pin.version != kindidentity.DatabaseEnrollmentKubernetesVersion || !pin.available(now) || ctx.Err() != nil ||
		pin.generation != query.Generation || pin.receipt != digest || pin.serverSPKI != query.ServerSPKI ||
		pin.assignment != databaseEnrollmentReportAuthorization(assignment) ||
		!assignment.ValidEnrollment(query.Scope, query.Generation, assignment.ObservedAt, now) ||
		!pin.foundationAudit.ValidForProvider(query, digest, assignment, now) {
		return none, dborderowner.ErrUnavailable
	}
	return pin.foundationAudit, nil
}

func (s *DatabaseEnrollmentReports) readSubmittedWitness(ctx context.Context, scope dborderowner.Scope,
	generation string,
) (DatabaseEnrollmentReportReadback, error) {
	var none DatabaseEnrollmentReportReadback
	ctx, stop := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer stop()
	before, err := s.submittedWitness(ctx, scope, generation)
	if err != nil {
		return none, err
	}
	ctx, expire := context.WithDeadline(ctx, before.ValidUntil())
	defer expire()
	readback, digest, err := s.readCurrent(ctx, scope, generation)
	if err != nil {
		return none, err
	}
	if !before.ValidForEnrollmentReadback(readback.Receipt, digest, readback.OpenBaoServerSPKISHA256, readback.Assignment, time.Now()) {
		return none, dborderowner.ErrDenied
	}
	ctx, stopRead := context.WithDeadline(ctx, readback.Assignment.ValidUntil)
	defer stopRead()
	current, err := s.submittedWitness(ctx, scope, generation)
	if err != nil || ctx.Err() != nil ||
		!current.ValidForEnrollmentReadback(readback.Receipt, digest, readback.OpenBaoServerSPKISHA256, readback.Assignment, time.Now()) {
		return none, dborderowner.ErrUnavailable
	}
	return readback, nil
}

func (s *DatabaseEnrollmentReports) submittedWitness(ctx context.Context, scope dborderowner.Scope, generation string) (
	kindidentity.BaoDatabaseFoundationAuditWitness, error,
) {
	var witness kindidentity.BaoDatabaseFoundationAuditWitness
	raw, err := s.readWitness(ctx, scope, generation)
	if err != nil || len(raw) == 0 || len(raw) > store.DatabaseEnrollmentWitnessLimit ||
		json.Unmarshal(raw, &witness) != nil || !witness.Available || !time.Now().Before(witness.ValidUntil()) {
		return kindidentity.BaoDatabaseFoundationAuditWitness{}, dborderowner.ErrUnavailable
	}
	canonical, err := json.Marshal(witness)
	if err != nil || !bytes.Equal(raw, canonical) || ctx.Err() != nil {
		return kindidentity.BaoDatabaseFoundationAuditWitness{}, dborderowner.ErrUnavailable
	}
	return witness, nil
}

func (p databaseEnrollmentReportPin) available(now time.Time) bool {
	return !p.revoked && now.Before(p.expiresAt) &&
		(p.version != kindidentity.DatabaseEnrollmentKubernetesVersion || now.Before(p.foundationAudit.ValidUntil()))
}

func (p databaseEnrollmentReportPin) sameAuthorization(other databaseEnrollmentReportPin) bool {
	p.expiresAt, p.observedAt = other.expiresAt, other.observedAt
	p.foundationAudit = other.foundationAudit
	return p == other
}

func (s *DatabaseEnrollmentReports) revokeFoundationAudit(request kindidentity.BaoDatabaseEnrollmentReportRequest) {
	scope := request.Receipt.Scope
	witness := request.FoundationAudit
	s.mu.Lock()
	defer s.mu.Unlock()
	if !time.Now().Before(request.Assignment.ValidUntil) {
		return
	}
	pin, found := s.pins[scope]
	assignment := databaseEnrollmentReportAuthorization(request.Assignment)
	if found && pin.version == request.Version && pin.generation == request.Receipt.Generation &&
		pin.receipt == witness.ReceiptSHA256 && pin.serverSPKI == request.OpenBaoServerSPKISHA256 &&
		pin.assignment == assignment && !witness.ObservedAt.Before(pin.foundationAudit.ObservedAt) {
		pin.foundationAudit = witness
		s.pins[scope] = pin
	}
	if !found && len(s.pins) < databaseEnrollmentReportLimit {
		// A matching positive report may already be in flight. Keep the
		// revocation through its admission window.
		s.pins[scope] = databaseEnrollmentReportPin{
			version: request.Version, generation: request.Receipt.Generation, receipt: witness.ReceiptSHA256,
			serverSPKI: request.OpenBaoServerSPKISHA256, assignment: assignment, foundationAudit: witness,
			expiresAt: request.Assignment.ValidUntil,
		}
	}
}

func (s *DatabaseEnrollmentReports) revoke(scope dborderowner.Scope, expected databaseEnrollmentReportPin) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, found := s.pins[scope]; found && current == expected {
		current.revoked = true
		s.pins[scope] = current
	}
}

func (s *DatabaseEnrollmentReports) readCurrent(ctx context.Context, scope dborderowner.Scope, generation string,
) (DatabaseEnrollmentReportReadback, [sha256.Size]byte, error) {
	var none DatabaseEnrollmentReportReadback
	var zero [sha256.Size]byte
	started := time.Now()
	readback, err := s.observe(ctx, scope, generation)
	if err != nil {
		return none, zero, err
	}
	if ctx.Err() != nil || !readback.Assignment.ValidEnrollment(scope, generation, started, time.Now()) {
		return none, zero, dborderowner.ErrUnavailable
	}
	if readback.Receipt.Scope != scope || readback.Receipt.Generation != generation ||
		readback.Receipt.Version != s.version || readback.OpenBaoServerSPKISHA256 == zero || !readback.validIssuer() {
		return none, zero, dborderowner.ErrDenied
	}
	readback = readback.clone()
	digest, err := kindidentity.DatabaseEnrollmentReceiptSHA256(readback.Receipt)
	if err != nil {
		return none, zero, dborderowner.ErrDenied
	}
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(readback.Assignment.ValidUntil) {
		readback.Assignment.ValidUntil = deadline.UTC()
	}
	return readback, digest, nil
}

func databaseEnrollmentReportAuthorization(fact kindidentity.DatabaseEnrollmentConfirmation) kindidentity.DatabaseEnrollmentConfirmation {
	fact.ObservedAt, fact.ValidUntil = time.Time{}, time.Time{}
	return fact
}

func (r DatabaseEnrollmentReportReadback) validIssuer() bool {
	var zero [sha256.Size]byte
	switch r.Receipt.Version {
	case 1:
		return r.IssuerSPKISHA256 != zero && r.OpenBaoServerSPKISHA256 != r.IssuerSPKISHA256 &&
			r.Receipt.IssuerSPKI == hex.EncodeToString(r.IssuerSPKISHA256[:])
	case kindidentity.DatabaseEnrollmentKubernetesVersion:
		return r.IssuerSPKISHA256 == zero && r.Receipt.IssuerSPKI == "" && r.Receipt.Kubernetes != nil
	default:
		return false
	}
}

func (r DatabaseEnrollmentReportReadback) clone() DatabaseEnrollmentReportReadback {
	r.Receipt.Identities = slices.Clone(r.Receipt.Identities)
	if r.Receipt.Kubernetes != nil {
		roles := *r.Receipt.Kubernetes
		r.Receipt.Kubernetes = &roles
	}
	return r
}
