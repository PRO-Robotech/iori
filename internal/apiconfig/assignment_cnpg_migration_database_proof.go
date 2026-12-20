// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const AssignmentCNPGMigrationDatabaseProofPath = "/internal/iori/v1/cnpg-migration-database-proof"

const (
	nativeMigrationDatabaseOrigin = "https://iori-controller-native-create.prt-iori.svc.cluster.local:20443"
	nativeMigrationDatabaseURI    = "spiffe://iori-kind.local/owners/iori-database-provider"
	migrationDatabasePacketLimit  = 16 << 10
)

type cnpgMigrationDatabaseProofRequest struct {
	Version           int                      `json:"version"`
	Challenge         string                   `json:"challenge"`
	Subject           string                   `json:"subject"`
	Order             dborderowner.EffectOrder `json:"order"`
	RegisteredVersion string                   `json:"registeredVersion"`
}

type cnpgMigrationDatabaseProofReply struct {
	Challenge string                                           `json:"challenge"`
	Fact      dborderbridge.NativeMigrationDatabaseObservation `json:"fact"`
}

func (q cnpgMigrationDatabaseProofRequest) valid(installation string) bool {
	return q.Version == 1 && jwsv1.ValidJTI(q.Challenge) && validCNPGQualificationOrder(installation, q.Order) &&
		validMigrationDatabaseSubjectVersion(q.Subject, q.RegisteredVersion)
}

func validMigrationDatabaseSubjectVersion(subject, version string) bool {
	user, human := strings.CutPrefix(subject, "user:")
	stamp, registered := databaseidentity.RegistrationTime(version)
	return human && ids.IsValid(user, "usr") && registered && !stamp.After(time.Now())
}

func (q cnpgMigrationDatabaseProofRequest) accepts(fact dborderbridge.NativeMigrationDatabaseObservation, started, now time.Time) bool {
	scope := q.Order.Key.Scope
	a := scope.Address
	return fact.Database.Order == q.Order && fact.Database.RegisteredVersion == q.RegisteredVersion &&
		fact.Database.Namespace.Scope == scope &&
		fact.Database.SourceID == databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, q.Order.Key.RequestID) &&
		currentMigrationPrimary(fact, started, now)
}

func currentMigrationPrimary(fact dborderbridge.NativeMigrationDatabaseObservation, started, now time.Time) bool {
	return workloaddelivery.ValidMaterialDigest(fact.ServerLeafDERSHA256) && !fact.ObservedAt.Before(started) &&
		dborderstatus.FreshWindow(fact.ObservedAt, now, fact.FreshUntil) &&
		fact.FreshUntil.Sub(fact.ObservedAt) <= dborderowner.DatabaseProviderProbeLifetime && !fact.ValidUntil.Before(fact.FreshUntil)
}

func newCNPGMigrationDatabaseTransport(installation string, transport ownerhttp.Config, path string) (*ownerhttp.Client, error) {
	if !jwsv1.ValidID(installation) || transport.PeerSPKISHA256 == ([sha256.Size]byte{}) ||
		(transport.Path != "" && transport.Path != path) {
		return nil, dborderowner.ErrInvalid
	}
	transport.Path = path
	transport.RequestLimit, transport.ResponseLimit = migrationDatabasePacketLimit, migrationDatabasePacketLimit
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	return ownerhttp.New(transport)
}

// NewAssignmentCNPGMigrationDatabaseProofClient reads the exact current
// order, registered Version, human Kaname grant and observed primary. The
// controller's private listener supplies the proof over pinned mTLS.
func NewAssignmentCNPGMigrationDatabaseProofClient(installation string, transport ownerhttp.Config) (dborderbridge.ReadNativeMigrationDatabaseOrder, error) {
	client, err := newCNPGMigrationDatabaseTransport(installation, transport, AssignmentCNPGMigrationDatabaseProofPath)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, subject string, order dborderowner.EffectOrder, version string) (dborderbridge.NativeMigrationDatabaseObservation, error) {
		var empty dborderbridge.NativeMigrationDatabaseObservation
		started := time.Now()
		challenge, err := uuid.NewRandom()
		if err != nil {
			return empty, dborderowner.ErrUnavailable
		}
		request := cnpgMigrationDatabaseProofRequest{Version: 1, Challenge: challenge.String(), Subject: subject,
			Order: order, RegisteredVersion: version}
		if !request.valid(installation) {
			return empty, dborderowner.ErrDenied
		}
		raw, err := postQualification(ctx, client, request)
		if err != nil {
			return empty, err
		}
		var reply cnpgMigrationDatabaseProofReply
		if !decodeDatabaseOwnerPacket(raw, &reply) || reply.Challenge != request.Challenge ||
			!request.accepts(reply.Fact, started, time.Now()) {
			return empty, dborderowner.ErrDenied
		}
		return reply.Fact, nil
	}, nil
}

func cnpgMigrationDatabaseProofHandler(installation string, caller AssignmentDatabaseQualificationPeer,
	read dborderbridge.ReadNativeMigrationDatabaseOrder,
) http.Handler {
	slots := make(chan struct{}, 4)
	return qualificationOwnerHandler(AssignmentCNPGMigrationDatabaseProofPath, migrationDatabasePacketLimit,
		dborderowner.DatabaseProviderProbeLifetime, caller, func(ctx context.Context, raw []byte) ([]byte, error) {
			started := time.Now()
			var request cnpgMigrationDatabaseProofRequest
			if !decodeDatabaseOwnerPacket(raw, &request) || !request.valid(installation) {
				return nil, dborderowner.ErrDenied
			}
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				return nil, dborderowner.ErrUnavailable
			}
			fact, err := read(ctx, request.Subject, request.Order, request.RegisteredVersion)
			if errors.Is(err, dborderowner.ErrNotFound) {
				return nil, dborderowner.ErrDenied
			}
			if err != nil {
				return nil, err
			}
			if deadline, ok := ctx.Deadline(); ok && deadline.Before(fact.FreshUntil) {
				fact.FreshUntil = deadline.UTC()
			}
			if !request.accepts(fact, started, time.Now()) {
				return nil, dborderowner.ErrUnavailable
			}
			return json.Marshal(cnpgMigrationDatabaseProofReply{Challenge: request.Challenge, Fact: fact})
		})
}

func attachCNPGMigrationDatabaseProof(server *http.Server, installation string, callers []AssignmentDatabaseQualificationPeer,
	existing []AssignmentDatabaseQualificationPeer,
	read dborderbridge.ReadNativeMigrationDatabaseOrder, preview dborderbridge.ReadNativeMigrationDatabase,
) error {
	if !jwsv1.ValidID(installation) || read == nil || len(callers) == 0 || len(callers) > 2 ||
		server == nil || server.Handler == nil || server.TLSConfig == nil || server.TLSConfig.VerifyConnection == nil ||
		server.TLSConfig.GetConfigForClient != nil || len(server.TLSConfig.Certificates) != 1 ||
		server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || server.TLSConfig.ClientCAs == nil ||
		(len(callers) == 2 && preview == nil) {
		return dborderowner.ErrInvalid
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	handlers := make([]http.Handler, len(callers))
	for index, caller := range callers {
		if leaf == nil || !ownerhttp.ValidPeerURI(caller.URI) || caller.SPKISHA256 == ([sha256.Size]byte{}) ||
			ownerhttp.MatchesPeerURI(leaf, caller.URI) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == caller.SPKISHA256 {
			return dborderowner.ErrDenied
		}
		handlers[index] = cnpgMigrationDatabaseProofHandler(installation, caller, read)
	}
	callers = append([]AssignmentDatabaseQualificationPeer(nil), callers...)
	var previewHandler http.Handler
	if len(callers) == 2 {
		previewHandler = cnpgMigrationPreviewHandler(installation, callers[1], preview)
	}
	migrationPeer := func(state *tls.ConnectionState) int {
		for index, peer := range callers {
			if databaseOwnerPeerIdentity(peer.URI, peer.SPKISHA256, state) {
				return index
			}
		}
		return -1
	}
	cfg := server.TLSConfig.Clone()
	other := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) != 0 && migrationPeer(&state) >= 0 && ownerhttp.PeerValidAt(state, time.Now()) {
			return nil
		}
		return other(state)
	}
	server.TLSConfig = cfg
	routes := server.Handler
	existing = slices.Clone(existing)
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		index := migrationPeer(r.TLS)
		if r.URL.Path == AssignmentCNPGMigrationPreviewPath {
			if index != 1 || previewHandler == nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			previewHandler.ServeHTTP(w, r)
			return
		}
		if index >= 0 && r.URL.Path == AssignmentCNPGMigrationDatabaseProofPath {
			handlers[index].ServeHTTP(w, r)
			return
		}
		if r.URL.Path == AssignmentCNPGMigrationDatabaseProofPath ||
			(index >= 0 && !slices.Contains(existing, callers[index])) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		routes.ServeHTTP(w, r)
	})
	return nil
}

type ReadAssignmentCNPGMigrationJob func(context.Context, jobledger.Key) (dbordereffect.CNPGMigrationJob, error)

// NewAssignmentCNPGMigrationStateReader composes the independently current
// Job definition and provider proof for human approval before a Pod exists.
func NewAssignmentCNPGMigrationStateReader(readJob ReadAssignmentCNPGMigrationJob, readDatabase dborderbridge.ReadNativeMigrationDatabaseOrder,
) (dbordereffect.ReadCNPGMigrationState, error) {
	if readJob == nil || readDatabase == nil {
		return nil, dborderowner.ErrInvalid
	}
	return func(ctx context.Context, subject string, key jobledger.Key, order dborderowner.EffectOrder, version string) (dbordereffect.CNPGMigrationState, error) {
		var empty dbordereffect.CNPGMigrationState
		if ctx == nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		job, err := readJob(ctx, key)
		if err != nil {
			return empty, err
		}
		if key != job.Key {
			return empty, dborderowner.ErrDenied
		}
		fact, err := readDatabase(ctx, subject, order, version)
		if err != nil {
			return empty, err
		}
		ctx, cancel := context.WithDeadline(ctx, fact.FreshUntil)
		defer cancel()
		current, err := readJob(ctx, key)
		if err != nil {
			return empty, err
		}
		if current != job {
			return empty, dborderowner.ErrDenied
		}
		if ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		return cnpgMigrationState(order, version, job, fact)
	}, nil
}

func cnpgMigrationState(order dborderowner.EffectOrder, version string, job dbordereffect.CNPGMigrationJob,
	fact dborderbridge.NativeMigrationDatabaseObservation,
) (dbordereffect.CNPGMigrationState, error) {
	state := dbordereffect.CNPGMigrationState{
		Target: dbordereffect.CNPGMigrationTarget{Job: job, Database: fact.Database}, ServerLeafDERSHA256: fact.ServerLeafDERSHA256,
		ObservedAt: fact.ObservedAt, FreshUntil: fact.FreshUntil, ValidUntil: fact.ValidUntil,
	}
	if order != fact.Database.Order || version != fact.Database.RegisteredVersion {
		return dbordereffect.CNPGMigrationState{}, dborderowner.ErrDenied
	}
	if _, err := dbordereffect.CNPGMigrationTargetDigest(state.Target); err != nil {
		return dbordereffect.CNPGMigrationState{}, dborderowner.ErrDenied
	}
	return state, nil
}
