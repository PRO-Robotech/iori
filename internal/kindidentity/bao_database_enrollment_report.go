// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	BaoDatabaseEnrollmentReportPath  = "/internal/iori/v1/database-enrollment-report"
	BaoDatabaseEnrollmentReportLimit = 16 << 10
)

// BaoDatabaseEnrollmentReportRequest carries the public receipt and the
// dispatching controller's most recent pre-provider authority observation.
type BaoDatabaseEnrollmentReportRequest struct {
	Version                 int                               `json:"version"`
	Nonce                   string                            `json:"nonce"`
	Receipt                 DatabaseEnrollmentReceipt         `json:"receipt"`
	OpenBaoServerSPKISHA256 [sha256.Size]byte                 `json:"openBaoServerSpkiSha256"`
	Assignment              DatabaseEnrollmentConfirmation    `json:"assignment"`
	FoundationAudit         BaoDatabaseFoundationAuditWitness `json:"foundationAudit,omitzero"`
}

// BaoDatabaseEnrollmentReportObservation comes from the directory's own
// fresh OpenBao and assignment reads. Its digest covers the entire receipt.
type BaoDatabaseEnrollmentReportObservation struct {
	ReceiptSHA256           [sha256.Size]byte              `json:"receiptSha256"`
	OpenBaoServerSPKISHA256 [sha256.Size]byte              `json:"openBaoServerSpkiSha256"`
	IssuerSPKISHA256        [sha256.Size]byte              `json:"issuerSpkiSha256,omitzero"`
	Assignment              DatabaseEnrollmentConfirmation `json:"assignment"`
}

type BaoDatabaseEnrollmentReportResponse struct {
	Request     BaoDatabaseEnrollmentReportRequest     `json:"request"`
	Observation BaoDatabaseEnrollmentReportObservation `json:"observation"`
}

// BaoDatabaseEnrollmentSubmission acknowledges only durable receipt of the
// public witness. The writer must independently examine the OpenBao provider.
type BaoDatabaseEnrollmentSubmission struct {
	Nonce         string            `json:"nonce"`
	ReceiptSHA256 [sha256.Size]byte `json:"receiptSha256"`
	State         string            `json:"state"`
}

func (r BaoDatabaseEnrollmentReportRequest) Submission() BaoDatabaseEnrollmentSubmission {
	state := "pending"
	if !r.FoundationAudit.Available {
		state = "revoked"
	}
	return BaoDatabaseEnrollmentSubmission{Nonce: r.Nonce, ReceiptSHA256: r.FoundationAudit.ReceiptSHA256, State: state}
}

func (r BaoDatabaseEnrollmentReportRequest) MatchesCurrentAssignment(current DatabaseEnrollmentConfirmation) bool {
	return r.Assignment.sameAssignment(current)
}

func (r BaoDatabaseEnrollmentReportRequest) Valid(now time.Time) bool {
	receipt := r.Receipt
	digest, err := DatabaseEnrollmentReceiptSHA256(receipt)
	if err != nil || r.Version != receipt.Version || !jwsv1.ValidJTI(r.Nonce) || r.OpenBaoServerSPKISHA256 == ([sha256.Size]byte{}) ||
		r.OpenBaoServerSPKISHA256 == baoDatabaseControllerPin(receipt.IssuerSPKI) ||
		!r.Assignment.ValidEnrollment(receipt.Scope, receipt.Generation, r.Assignment.ObservedAt, now) {
		return false
	}
	if r.Version == DatabaseEnrollmentKubernetesVersion {
		return r.FoundationAudit.validForReport(r, digest, now)
	}
	return r.FoundationAudit == (BaoDatabaseFoundationAuditWitness{})
}

func (r BaoDatabaseEnrollmentReportResponse) Valid(request BaoDatabaseEnrollmentReportRequest, started, now time.Time) bool {
	if !request.Valid(now) || (request.Version == DatabaseEnrollmentKubernetesVersion && !request.FoundationAudit.Available) ||
		!r.Observation.Assignment.ValidEnrollment(request.Receipt.Scope, request.Receipt.Generation, started, now) ||
		!r.Observation.Assignment.sameAssignment(request.Assignment) || r.Observation.OpenBaoServerSPKISHA256 != request.OpenBaoServerSPKISHA256 ||
		r.Observation.IssuerSPKISHA256 != baoDatabaseControllerPin(request.Receipt.IssuerSPKI) {
		return false
	}
	digest, err := DatabaseEnrollmentReceiptSHA256(request.Receipt)
	if err != nil || r.Observation.ReceiptSHA256 != digest {
		return false
	}
	expected, err := json.Marshal(request)
	if err != nil {
		return false
	}
	actual, err := json.Marshal(r.Request)
	return err == nil && bytes.Equal(expected, actual)
}

func DecodeBaoDatabaseEnrollmentReportPacket[T BaoDatabaseEnrollmentReportRequest | BaoDatabaseEnrollmentReportResponse](raw []byte, into *T) bool {
	return len(raw) <= BaoDatabaseEnrollmentReportLimit && decodeBaoDatabaseControllerPacket(raw, into)
}

// DatabaseEnrollmentReceiptSHA256 verifies the native receipt schema and
// fingerprints all its public fields. A digest conveys no authorization.
func DatabaseEnrollmentReceiptSHA256(r DatabaseEnrollmentReceipt) ([sha256.Size]byte, error) {
	var none [sha256.Size]byte
	names, err := dbordereffect.DatabaseEnrollmentNames(r.Scope, r.Generation)
	if err != nil || r.Namespace != names.Namespace || r.OrderPrefix != names.OrderPrefix ||
		!jwsv1.ValidID(r.NamespaceID) || r.NamespaceID == "root" || r.PrimaryMount != databasePrimaryMount ||
		r.BindingMount != databaseBindingMount || r.PrimaryAccessor == r.BindingAccessor ||
		!validEnrollmentReportAccessor(r.PrimaryAccessor, "kv_") || !validEnrollmentReportAccessor(r.BindingAccessor, "kv_") ||
		baoDatabaseControllerPin(r.PlanSHA256) == none {
		return none, dborderowner.ErrInvalid
	}
	var domain string
	switch r.Version {
	case 1:
		if !validDatabaseCertificateEnrollmentReceipt(r, names) {
			return none, dborderowner.ErrInvalid
		}
		domain = "iori/database/openbao/enrollment-report/v1\x00"
	case DatabaseEnrollmentKubernetesVersion:
		manifest, digest, err := DatabaseKubernetesEnrollmentManifest(r.Scope, r.Generation)
		if err != nil || r.AuthMount != FoundationAuthMount || !validEnrollmentReportAccessor(r.AuthMountAccessor, "auth_kubernetes_") ||
			r.IssuerSPKI != "" || r.Identities != nil || r.Kubernetes == nil || *r.Kubernetes != manifest || r.PlanSHA256 != digest {
			return none, dborderowner.ErrInvalid
		}
		domain = "iori/database/openbao/enrollment-report/v2\x00"
	default:
		return none, dborderowner.ErrInvalid
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return none, dborderowner.ErrInvalid
	}
	return sha256.Sum256(append([]byte(domain), raw...)), nil
}

func validDatabaseCertificateEnrollmentReceipt(r DatabaseEnrollmentReceipt, names dbordereffect.OpenBaoDatabaseEnrollmentNames) bool {
	var none [sha256.Size]byte
	roleNames := names.RoleNames()
	if r.AuthMount != databaseCertMount || !validEnrollmentReportAccessor(r.AuthMountAccessor, "auth_cert_") ||
		baoDatabaseControllerPin(r.IssuerSPKI) == none || r.Kubernetes != nil || len(r.Identities) != len(roleNames) {
		return false
	}
	entities, keys := make(map[string]bool, len(roleNames)), make(map[string]bool, len(roleNames))
	for i, identity := range r.Identities {
		name := roleNames[i]
		if identity.Role != name || identity.Policy != name || !jwsv1.ValidID(identity.EntityID) || entities[identity.EntityID] ||
			baoDatabaseControllerPin(identity.SPKISHA256) == none || keys[identity.SPKISHA256] {
			return false
		}
		entities[identity.EntityID], keys[identity.SPKISHA256] = true, true
	}
	return true
}

func validEnrollmentReportAccessor(accessor, prefix string) bool {
	return jwsv1.ValidID(accessor) && strings.HasPrefix(accessor, prefix) && accessor != prefix
}

// NewBaoDatabaseEnrollmentReportClient submits a verified OpenBao receipt to
// the scoped installation directory. Every send uses a new nonce and remains
// bounded by an independent confirmation on both sides of the request.
func NewBaoDatabaseEnrollmentReportClient(scope dborderowner.Scope, transport ownerhttp.Config, serverSPKI, issuerSPKI [sha256.Size]byte,
	confirm BaoDatabaseEnrollmentConfirmationSource,
) (func(context.Context, DatabaseEnrollmentReceipt) error, error) {
	if issuerSPKI == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	return newBaoDatabaseEnrollmentReportClient(scope, transport, serverSPKI, issuerSPKI, 1, confirm)
}

func newBaoDatabaseEnrollmentReportClient(scope dborderowner.Scope, transport ownerhttp.Config, serverSPKI, issuerSPKI [sha256.Size]byte,
	version int, confirm BaoDatabaseEnrollmentConfirmationSource,
) (func(context.Context, DatabaseEnrollmentReceipt) error, error) {
	if !dborderbridge.ValidNativePublicationScope(scope) || confirm == nil || serverSPKI == ([sha256.Size]byte{}) ||
		serverSPKI == issuerSPKI || serverSPKI == transport.PeerSPKISHA256 {
		return nil, dborderowner.ErrInvalid
	}
	client, timeout, err := newBaoDatabaseControllerDirectoryClient(transport, BaoDatabaseEnrollmentReportPath, BaoDatabaseEnrollmentReportLimit)
	if err != nil {
		return nil, err
	}
	post := func(ctx context.Context, request BaoDatabaseEnrollmentReportRequest) (BaoDatabaseEnrollmentReportResponse, error) {
		var reply BaoDatabaseEnrollmentReportResponse
		err := postBaoDatabaseControllerPacket(ctx, client, request, &reply)
		return reply, err
	}
	return func(ctx context.Context, receipt DatabaseEnrollmentReceipt) error {
		if receipt.Scope != scope || receipt.Version != version || baoDatabaseControllerPin(receipt.IssuerSPKI) != issuerSPKI {
			return dborderowner.ErrDenied
		}
		return sendBaoDatabaseEnrollmentReport(ctx, receipt, serverSPKI, timeout, confirm, post)
	}, nil
}

func sendBaoDatabaseEnrollmentReport(ctx context.Context, receipt DatabaseEnrollmentReceipt, serverSPKI [sha256.Size]byte,
	timeout time.Duration, confirm BaoDatabaseEnrollmentConfirmationSource,
	post func(context.Context, BaoDatabaseEnrollmentReportRequest) (BaoDatabaseEnrollmentReportResponse, error),
) error {
	return sendBaoDatabaseEnrollmentWitness(ctx, receipt, serverSPKI, timeout, confirm,
		func(ctx context.Context, request BaoDatabaseEnrollmentReportRequest, started time.Time) (time.Time, error) {
			reply, err := post(ctx, request)
			if err != nil || !reply.Valid(request, started, time.Now()) {
				return time.Time{}, dborderowner.ErrUnavailable
			}
			return reply.Observation.Assignment.ValidUntil, nil
		})
}

func newBaoDatabaseEnrollmentSubmissionClient(scope dborderowner.Scope, transport ownerhttp.Config, serverSPKI [sha256.Size]byte,
	confirm BaoDatabaseEnrollmentConfirmationSource,
) (func(context.Context, DatabaseEnrollmentReceipt) error, error) {
	if !dborderbridge.ValidNativePublicationScope(scope) || confirm == nil || serverSPKI == ([sha256.Size]byte{}) ||
		serverSPKI == transport.PeerSPKISHA256 {
		return nil, dborderowner.ErrInvalid
	}
	client, timeout, err := newDatabaseEnrollmentDirectoryClient(transport, BaoDatabaseEnrollmentReportPath, BaoDatabaseEnrollmentReportLimit)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, receipt DatabaseEnrollmentReceipt) error {
		if receipt.Scope != scope || receipt.Version != DatabaseEnrollmentKubernetesVersion {
			return dborderowner.ErrDenied
		}
		return sendBaoDatabaseEnrollmentWitness(ctx, receipt, serverSPKI, timeout, confirm,
			func(ctx context.Context, request BaoDatabaseEnrollmentReportRequest, _ time.Time) (time.Time, error) {
				var reply BaoDatabaseEnrollmentSubmission
				if err := postBaoDatabaseControllerPacket(ctx, client, request, &reply); err != nil ||
					reply != request.Submission() || reply.State != "pending" {
					return time.Time{}, dborderowner.ErrUnavailable
				}
				return request.Assignment.ValidUntil, nil
			})
	}, nil
}

func sendBaoDatabaseEnrollmentWitness(ctx context.Context, receipt DatabaseEnrollmentReceipt, serverSPKI [sha256.Size]byte,
	timeout time.Duration, confirm BaoDatabaseEnrollmentConfirmationSource,
	post func(context.Context, BaoDatabaseEnrollmentReportRequest, time.Time) (time.Time, error),
) error {
	if ctx == nil || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	if _, err := DatabaseEnrollmentReceiptSHA256(receipt); err != nil {
		return err
	}
	scope := receipt.Scope
	started := time.Now()
	attempt, cancel := context.WithDeadline(ctx, started.Add(timeout))
	defer cancel()
	before, err := confirm(attempt, scope, receipt.Generation)
	if err != nil || attempt.Err() != nil || !before.ValidEnrollment(scope, receipt.Generation, started, time.Now()) {
		return dborderowner.ErrUnavailable
	}
	attempt, finish := context.WithDeadline(attempt, before.ValidUntil)
	defer finish()
	nonce, err := uuid.NewRandom()
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	request := BaoDatabaseEnrollmentReportRequest{Version: receipt.Version, Nonce: nonce.String(), Receipt: receipt,
		OpenBaoServerSPKISHA256: serverSPKI, Assignment: before}
	if receipt.Version == DatabaseEnrollmentKubernetesVersion {
		request.FoundationAudit = observeDatabaseFoundationAudit(attempt, request)
	}
	sent := time.Now()
	if attempt.Err() != nil || !request.Valid(sent) {
		return dborderowner.ErrUnavailable
	}
	until, err := post(attempt, request, sent)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	recheck, stop := context.WithDeadline(attempt, until)
	defer stop()
	afterStarted := time.Now()
	after, err := confirm(recheck, scope, receipt.Generation)
	if err != nil || databaseEnrollmentContextErr(recheck) != nil || !after.ValidEnrollment(scope, receipt.Generation, afterStarted, time.Now()) ||
		!after.sameAssignment(before) {
		return dborderowner.ErrUnavailable
	}
	return nil
}
