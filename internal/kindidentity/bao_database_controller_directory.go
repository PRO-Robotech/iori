// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	BaoDatabaseEnrollmentConfirmationPath  = "/internal/iori/v1/database-enrollment-confirm"
	BaoDatabaseEnrollmentConfirmationLimit = 4096
	BaoDatabaseControllerWorkPath          = "/internal/iori/v1/database-controller-work"
	BaoDatabaseControllerWorkLimit         = 24 << 10
	BaoDatabaseControllerWorkMaxKeys       = 32
)

type BaoDatabaseControllerWorkRequest struct {
	Version        int    `json:"version"`
	Nonce          string `json:"nonce"`
	InstallationID string `json:"installationId"`
}

func (r BaoDatabaseControllerWorkRequest) Valid() bool {
	return r.Version == 1 && jwsv1.ValidJTI(r.Nonce) && jwsv1.ValidID(r.InstallationID)
}

// BaoDatabaseControllerWork is a candidate from the installation directory.
// Enrollment and publication effects need their own authoritative confirmations.
type BaoDatabaseControllerWork struct {
	Scope                dborderowner.Scope `json:"scope"`
	EnrollmentGeneration string             `json:"enrollmentGeneration"`
	PublicationKeys      []dborderowner.Key `json:"publicationKeys"`
}

func (w BaoDatabaseControllerWork) Valid(installation string) bool {
	if w.Scope.InstallationID != installation || !dborderbridge.ValidNativePublicationScope(w.Scope) ||
		!jwsv1.ValidJTI(w.EnrollmentGeneration) || len(w.PublicationKeys) > BaoDatabaseControllerWorkMaxKeys {
		return false
	}
	seen := make(map[string]bool, len(w.PublicationKeys))
	for _, key := range w.PublicationKeys {
		if key.Scope != w.Scope || !databaseidentity.ValidRequestID(key.RequestID) || seen[key.RequestID] {
			return false
		}
		seen[key.RequestID] = true
	}
	return true
}

type BaoDatabaseControllerWorkResponse struct {
	Request BaoDatabaseControllerWorkRequest `json:"request"`
	Work    *BaoDatabaseControllerWork       `json:"work"`
}

func (r BaoDatabaseControllerWorkResponse) Valid(request BaoDatabaseControllerWorkRequest) bool {
	return r.Request == request && request.Valid() && (r.Work == nil || r.Work.Valid(request.InstallationID))
}

type BaoDatabaseEnrollmentConfirmationRequest struct {
	Version    int                `json:"version"`
	Nonce      string             `json:"nonce"`
	Scope      dborderowner.Scope `json:"scope"`
	Generation string             `json:"generation"`
}

func (r BaoDatabaseEnrollmentConfirmationRequest) Valid() bool {
	return r.Version == 1 && jwsv1.ValidJTI(r.Nonce) && dborderbridge.ValidNativePublicationScope(r.Scope) && jwsv1.ValidJTI(r.Generation)
}

type BaoDatabaseEnrollmentConfirmationResponse struct {
	Request      BaoDatabaseEnrollmentConfirmationRequest `json:"request"`
	Confirmation DatabaseEnrollmentConfirmation           `json:"confirmation"`
}

func (r BaoDatabaseEnrollmentConfirmationResponse) Valid(request BaoDatabaseEnrollmentConfirmationRequest, started, now time.Time) bool {
	return r.Request == request && request.Valid() && r.Confirmation.ValidEnrollment(request.Scope, request.Generation, started, now)
}

// ValidEnrollment checks a pre-provider authority observation. Such an
// observation identifies the assignment and WAL generation independently of
// a writer session, which may not exist yet.
func (fact DatabaseEnrollmentConfirmation) ValidEnrollment(scope dborderowner.Scope, generation string, started, now time.Time) bool {
	workloadValid := (fact.WorkloadServiceAccountID == "" && fact.WorkloadClientID == "") ||
		(ids.IsValid(fact.WorkloadServiceAccountID, "sva") && ids.IsValid(fact.WorkloadClientID, "soc"))
	return workloadValid && fact.WriterSessionID == "" && !fact.ObservedAt.IsZero() &&
		fact.valid(scope, generation, started, now) && fact.ValidUntil.Sub(fact.ObservedAt) <= dborderowner.DatabaseProviderProbeLifetime
}

func DecodeBaoDatabaseControllerPacket[T BaoDatabaseControllerWorkRequest | BaoDatabaseControllerWorkResponse |
	BaoDatabaseEnrollmentConfirmationRequest | BaoDatabaseEnrollmentConfirmationResponse](raw []byte, into *T) bool {
	return decodeBaoDatabaseControllerPacket(raw, into)
}

type BaoDatabaseControllerWorkSource func(context.Context) (*BaoDatabaseControllerWork, error)

type BaoDatabaseEnrollmentConfirmationSource func(context.Context, dborderowner.Scope, string) (DatabaseEnrollmentConfirmation, error)

func NewBaoDatabaseControllerWorkClient(installation string, transport ownerhttp.Config) (BaoDatabaseControllerWorkSource, error) {
	if !jwsv1.ValidID(installation) {
		return nil, dborderowner.ErrInvalid
	}
	client, timeout, err := newBaoDatabaseControllerDirectoryClient(transport, BaoDatabaseControllerWorkPath, BaoDatabaseControllerWorkLimit)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (*BaoDatabaseControllerWork, error) {
		if ctx == nil || ctx.Err() != nil {
			return nil, dborderowner.ErrUnavailable
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		nonce, err := uuid.NewRandom()
		if err != nil {
			return nil, dborderowner.ErrUnavailable
		}
		request := BaoDatabaseControllerWorkRequest{Version: 1, Nonce: nonce.String(), InstallationID: installation}
		var reply BaoDatabaseControllerWorkResponse
		if err := postBaoDatabaseControllerPacket(ctx, client, request, &reply); err != nil || !reply.Valid(request) {
			return nil, dborderowner.ErrUnavailable
		}
		return reply.Work, nil
	}, nil
}

func NewBaoDatabaseEnrollmentConfirmationClient(installation string, transport ownerhttp.Config) (BaoDatabaseEnrollmentConfirmationSource, error) {
	if !jwsv1.ValidID(installation) {
		return nil, dborderowner.ErrInvalid
	}
	client, timeout, err := newBaoDatabaseControllerDirectoryClient(transport, BaoDatabaseEnrollmentConfirmationPath, BaoDatabaseEnrollmentConfirmationLimit)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentConfirmation, error) {
		var none DatabaseEnrollmentConfirmation
		if ctx == nil || ctx.Err() != nil {
			return none, dborderowner.ErrUnavailable
		}
		if scope.InstallationID != installation {
			return none, dborderowner.ErrDenied
		}
		started := time.Now()
		ctx, cancel := context.WithDeadline(ctx, started.Add(timeout))
		defer cancel()
		nonce, err := uuid.NewRandom()
		if err != nil {
			return none, dborderowner.ErrUnavailable
		}
		request := BaoDatabaseEnrollmentConfirmationRequest{Version: 1, Nonce: nonce.String(), Scope: scope, Generation: generation}
		if !request.Valid() {
			return none, dborderowner.ErrInvalid
		}
		var reply BaoDatabaseEnrollmentConfirmationResponse
		if err := postBaoDatabaseControllerPacket(ctx, client, request, &reply); err != nil || !reply.Valid(request, started, time.Now()) {
			return none, dborderowner.ErrUnavailable
		}
		fact := reply.Confirmation
		deadline, _ := ctx.Deadline()
		fact.ValidUntil = earlierDatabaseEnrollmentDeadline(fact.ValidUntil, deadline).UTC()
		if checkDatabaseEnrollmentDeadline(ctx, fact.ValidUntil) != nil {
			return none, dborderowner.ErrUnavailable
		}
		return fact, nil
	}, nil
}

func newBaoDatabaseControllerDirectoryClient(transport ownerhttp.Config, path string, limit int) (*ownerhttp.Client, time.Duration, error) {
	if transport.PeerSPKISHA256 == ([sha256.Size]byte{}) || len(transport.ClientCertificate.Certificate) == 0 ||
		(transport.Path != "" && transport.Path != path) {
		return nil, 0, dborderowner.ErrInvalid
	}
	leaf, err := x509.ParseCertificate(transport.ClientCertificate.Certificate[0])
	if err != nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() == transport.PeerURI ||
		!ownerhttp.MatchesPeerURI(leaf, leaf.URIs[0].String()) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == transport.PeerSPKISHA256 {
		return nil, 0, dborderowner.ErrInvalid
	}
	transport.Path = path
	transport.RequestLimit, transport.ResponseLimit = limit, limit
	transport.MinTLSVersion = tls.VersionTLS13
	transport.CancelDialWithRequest = true
	if transport.Timeout == 0 || transport.Timeout > dborderowner.DatabaseProviderProbeLifetime {
		transport.Timeout = dborderowner.DatabaseProviderProbeLifetime
	}
	client, err := ownerhttp.New(transport)
	return client, transport.Timeout, err
}

func postBaoDatabaseControllerPacket[Request, Response any](ctx context.Context, client *ownerhttp.Client, request Request, reply *Response) error {
	body, err := json.Marshal(request)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	raw, err := client.Post(ctx, body)
	if err != nil || !decodeBaoDatabaseControllerPacket(raw, reply) || databaseEnrollmentContextErr(ctx) != nil {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func decodeBaoDatabaseControllerPacket[T any](raw []byte, into *T) bool {
	if json.Unmarshal(raw, into) != nil {
		return false
	}
	wire, err := json.Marshal(into)
	return err == nil && bytes.Equal(raw, wire)
}
