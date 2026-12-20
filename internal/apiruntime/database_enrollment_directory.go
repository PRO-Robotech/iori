// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/PRO-Robotech/corelib/httpbody"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type DatabaseEnrollmentDirectoryConfig struct {
	ClientCA    []byte
	ClientSPKI  [sha256.Size]byte
	WriterSPKI  [sha256.Size]byte
	OpenBaoSPKI [sha256.Size]byte
}

type scopeEnrollmentReader interface {
	ListCandidates(context.Context, store.Address, int) ([]store.Address, error)
	Resolve(context.Context, dborderowner.Scope, dborderowner.ScopeDirectoryConfirm) (dborderowner.ScopeEnrollmentObservation, error)
}

type databaseEnrollmentAuthority struct {
	installation     string
	controller       string
	workload         dborderbridge.InstallationWorkloadTarget
	cluster          string
	audience         string
	directory        scopeEnrollmentReader
	target           func(context.Context, store.Address) (*ioriv1.ControllerTarget, error)
	cursor           *service.DatabaseEnrollmentCursor
	slots            chan struct{}
	clientSPKI       [sha256.Size]byte
	writerSPKI       [sha256.Size]byte
	openBaoSPKI      [sha256.Size]byte
	submitReport     func(context.Context, store.DatabaseEnrollmentWitness) error
	readWitness      func(context.Context, dborderowner.Scope, string) ([]byte, error)
	activation       databasePublicationActivationStorage
	publicationReads databasePublicationReadStorage
	bindingControl   databaseBindingControlStorage
	bindingSlots     chan struct{}
	migrationReads   dbordereffect.ReadCNPGMigrationLease
}

func (c Config) mountDatabaseEnrollmentDirectory(ctx context.Context, server *http.Server, pool *pgxpool.Pool,
	svc *service.Service, wal store.WALAuthority,
) error {
	configuration := c.DatabaseEnrollmentDirectory
	projection := c.VaultProjectionAuthority
	if projection == nil || projection.NativeWorkloads == nil || projection.Subjects == nil ||
		c.WorkloadEnrollment == nil || !svc.AssignmentsEnabled() {
		return errors.New("database enrollment directory requires the native workload projection")
	}
	if configuration.OpenBaoSPKI == ([sha256.Size]byte{}) || configuration.WriterSPKI == ([sha256.Size]byte{}) ||
		configuration.OpenBaoSPKI == configuration.ClientSPKI || configuration.WriterSPKI == configuration.ClientSPKI ||
		configuration.WriterSPKI == configuration.OpenBaoSPKI {
		return errors.New("database enrollment directory requires independent OpenBao, platform and writer pins")
	}
	native := projection.NativeWorkloads
	directory, err := dborderowner.NewScopeEnrollmentDirectory(c.Vault.InstallationID, pool, wal)
	if err != nil {
		return err
	}
	if err := directory.CheckRuntime(ctx); err != nil {
		return err
	}
	if err := directory.CheckWitnessRuntime(ctx); err != nil {
		return err
	}
	if err := store.CheckDatabaseEnrollmentWitnessWrites(ctx, pool); err != nil {
		return err
	}
	if err := store.CheckDatabaseEnrollmentWitnessReads(ctx, pool); err != nil {
		return err
	}
	if err := store.CheckDatabasePublicationActivationStorage(ctx, pool); err != nil {
		return err
	}
	if err := store.CheckDatabasePublicationReadStorage(ctx, pool); err != nil {
		return err
	}
	if err := store.CheckDatabaseBindingControlStorage(ctx, pool); err != nil {
		return err
	}
	installation := native.Installation
	controller := "service_account:" + installation.ControllerSubjectID
	cursor, err := c.Cursors.NewDatabaseEnrollmentCursor(c.Vault.InstallationID, kindidentity.DatabaseEnrollmentDirectoryClientURI,
		installation.ControllerHomeAccountID, installation.ControllerSubjectID, installation.TargetID)
	if err != nil {
		return err
	}
	authority := &databaseEnrollmentAuthority{
		installation: c.Vault.InstallationID, controller: controller,
		workload: dborderbridge.InstallationWorkloadTarget{TargetID: installation.TargetID, ComponentID: native.ComponentID,
			RequiredPlatforms: []string{"linux/amd64"}},
		cluster: c.WorkloadEnrollment.ClusterID, audience: c.WorkloadEnrollment.VaultAudience,
		directory: directory, cursor: cursor, slots: make(chan struct{}, 4), clientSPKI: configuration.ClientSPKI,
		openBaoSPKI:      configuration.OpenBaoSPKI,
		writerSPKI:       configuration.WriterSPKI,
		publicationReads: newDatabasePublicationReadStorage(pool, wal, directory),
		bindingControl:   newDatabaseBindingControlStorage(pool, wal, directory),
		bindingSlots:     make(chan struct{}, 4),
		readWitness: func(ctx context.Context, scope dborderowner.Scope, generation string) ([]byte, error) {
			return store.ReadDatabaseEnrollmentWitness(ctx, pool, wal, scope.InstallationID, scope.Address, generation)
		},
		submitReport: func(ctx context.Context, witness store.DatabaseEnrollmentWitness) error {
			scope := dborderowner.Scope{InstallationID: witness.InstallationID, Address: witness.Address}
			return store.SubmitDatabaseEnrollmentWitness(ctx, pool, wal, witness, func(ctx context.Context, tx pgx.Tx) error {
				return directory.LockCurrentPair(ctx, tx, scope, witness.EnrollmentGeneration)
			})
		},
		activation: databasePublicationActivationStorage{
			record: func(ctx context.Context, receipt store.DatabasePublicationActivation, complete bool) (bool, error) {
				scope := dborderowner.Scope{InstallationID: receipt.InstallationID, Address: receipt.Address}
				return store.RecordDatabasePublicationActivation(ctx, pool, wal, receipt, complete, func(ctx context.Context, tx pgx.Tx) error {
					return directory.LockCurrentPair(ctx, tx, scope, receipt.EnrollmentGeneration)
				})
			},
			pull: func(ctx context.Context, scope dborderowner.Scope, writer string) ([]byte, error) {
				return store.ReadDatabasePublicationActivation(ctx, pool, wal, scope.InstallationID, scope.Address, writer)
			},
		},
		target: func(ctx context.Context, address store.Address) (*ioriv1.ControllerTarget, error) {
			if address.AccountID == installation.ControllerHomeAccountID {
				return nil, dborderowner.ErrDenied
			}
			allowed, err := projection.Subjects.CheckSubject(ctx, controller, "iori_environment:"+address.EnvironmentID, "v_readcontrollertarget")
			if err != nil || ctx.Err() != nil {
				return nil, dborderowner.ErrUnavailable
			}
			if !allowed {
				return nil, dborderowner.ErrDenied
			}
			// Enrollment can precede a physical Deployment. This read
			// checks the exact assignment plan and federated identity.
			return svc.ReadInstallationDatabaseTarget(ctx, installation, address, native.ComponentID)
		},
	}
	authority.mount(server)
	if c.DatabaseMigration != nil && projection.CNPGMigrationReadPeer != nil {
		if err := c.mountCNPGMigrationPublicationRead(ctx, server, pool, wal, authority); err != nil {
			return err
		}
	}
	return nil
}

func (a *databaseEnrollmentAuthority) mount(server *http.Server) {
	projection := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if enrollmentDirectoryPeer(request.TLS, kindidentity.DatabaseEnrollmentDirectoryClientURI) ||
			enrollmentDirectoryPeer(request.TLS, kindidentity.DatabaseWriterDirectoryClientURI) ||
			isDatabaseEnrollmentDirectoryPath(request.URL.Path) {
			a.ServeHTTP(w, request)
			return
		}
		projection.ServeHTTP(w, request)
	})
}

func isDatabaseEnrollmentDirectoryPath(path string) bool {
	return path == kindidentity.BaoDatabaseControllerWorkPath || path == kindidentity.BaoDatabaseEnrollmentConfirmationPath ||
		path == kindidentity.BaoDatabaseEnrollmentReportPath || path == kindidentity.BaoDatabasePublicationActivationPath ||
		isDatabaseWriterDirectoryPath(path) || databasePublicationReadKind(path) != "" || isDatabaseBindingControlPath(path)
}

func isDatabaseWriterDirectoryPath(path string) bool {
	return path == kindidentity.DatabaseBindingControlRequestPath || path == kindidentity.DatabaseEnrollmentWitnessPath || path == kindidentity.DatabasePublicationActivationPullPath ||
		path == kindidentity.DatabasePublicationActivationDonePath || path == kindidentity.DatabasePublicationReadClaimPath ||
		path == kindidentity.DatabasePublicationReadDonePath
}

func enrollmentDirectoryPeer(state *tls.ConnectionState, uri string) bool {
	return state != nil && len(state.PeerCertificates) != 0 &&
		ownerhttp.MatchesPeerURI(state.PeerCertificates[0], uri)
}

func (a *databaseEnrollmentAuthority) allowed(state *tls.ConnectionState, path string, at time.Time) bool {
	uri, pin := kindidentity.DatabaseEnrollmentDirectoryClientURI, a.clientSPKI
	if isDatabaseWriterDirectoryPath(path) {
		uri, pin = kindidentity.DatabaseWriterDirectoryClientURI, a.writerSPKI
	}
	return enrollmentDirectoryPeer(state, uri) && ownerhttp.PeerValidAt(*state, at) &&
		sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) == pin
}

func (a *databaseEnrollmentAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	w.Header().Set("Cache-Control", "no-store")
	if !a.allowed(r.TLS, r.URL.Path, started) || len(r.Header.Values("Authorization")) != 0 ||
		len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.Header.Values("X-Vault-Token")) != 0 ||
		len(r.Header.Values("Cookie")) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var limit int
	switch r.RequestURI {
	case kindidentity.BaoDatabaseControllerWorkPath:
		limit = kindidentity.BaoDatabaseControllerWorkLimit
	case kindidentity.BaoDatabaseEnrollmentConfirmationPath:
		limit = kindidentity.BaoDatabaseEnrollmentConfirmationLimit
	case kindidentity.BaoDatabaseEnrollmentReportPath:
		limit = kindidentity.BaoDatabaseEnrollmentReportLimit
	case kindidentity.DatabaseEnrollmentWitnessPath:
		limit = kindidentity.DatabaseEnrollmentWitnessPacketLimit
	case kindidentity.BaoDatabasePublicationActivationPath, kindidentity.DatabasePublicationActivationPullPath, kindidentity.DatabasePublicationActivationDonePath:
		limit = kindidentity.BaoDatabasePublicationActivationLimit
	case kindidentity.BaoDatabaseInitialBindingPath, dborderbridge.NativePublicationConfirmationPath, kindidentity.DatabasePublicationCurrentPath,
		kindidentity.DatabasePublicationReadClaimPath, kindidentity.DatabasePublicationReadDonePath:
		limit = kindidentity.DatabasePublicationReadLimit
	case kindidentity.DatabaseBindingControlRequestPath, kindidentity.DatabaseBindingControlClaimPath, kindidentity.DatabaseBindingControlCompletePath:
		limit = kindidentity.DatabaseBindingControlLimit
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if httpbody.Cap(w, r, int64(limit)) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	slots := a.slots
	if isDatabaseBindingControlPath(r.RequestURI) {
		slots = a.bindingSlots
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	deadline := started.Add(dborderowner.DatabaseProviderProbeLifetime)
	for _, chain := range r.TLS.VerifiedChains {
		for _, cert := range chain {
			if cert.NotAfter.Before(deadline) {
				deadline = cert.NotAfter
			}
		}
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	response := http.NewResponseController(w)
	if err := response.SetReadDeadline(deadline); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil || len(r.Trailer) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var body any
	var status int
	switch r.RequestURI {
	case kindidentity.BaoDatabaseControllerWorkPath:
		body, status = a.work(ctx, raw)
	case kindidentity.BaoDatabaseEnrollmentConfirmationPath:
		body, status = a.confirm(ctx, raw, started)
		if confirmation, ok := body.(kindidentity.BaoDatabaseEnrollmentConfirmationResponse); ok && confirmation.Confirmation.ValidUntil.Before(deadline) {
			deadline = confirmation.Confirmation.ValidUntil
		}
	case kindidentity.BaoDatabaseEnrollmentReportPath:
		var submitUntil time.Time
		body, status, submitUntil = a.report(ctx, raw)
		if submitUntil.Before(deadline) {
			deadline = submitUntil
		}
	case kindidentity.DatabaseEnrollmentWitnessPath:
		var witnessUntil time.Time
		body, status, witnessUntil = a.witness(ctx, raw)
		if witnessUntil.Before(deadline) {
			deadline = witnessUntil
		}
	case kindidentity.BaoDatabasePublicationActivationPath, kindidentity.DatabasePublicationActivationDonePath, kindidentity.DatabasePublicationActivationPullPath:
		var activationUntil time.Time
		if r.RequestURI == kindidentity.DatabasePublicationActivationPullPath {
			body, status, activationUntil = a.pullActivation(ctx, raw)
		} else {
			body, status, activationUntil = a.recordActivation(ctx, raw, r.RequestURI == kindidentity.DatabasePublicationActivationDonePath)
		}
		if activationUntil.Before(deadline) {
			deadline = activationUntil
		}
	default:
		var until time.Time
		switch r.RequestURI {
		case kindidentity.DatabaseBindingControlRequestPath:
			body, status, until = a.bindingControlRequest(ctx, raw)
		case kindidentity.DatabaseBindingControlClaimPath:
			body, status, until = a.claimBindingControl(ctx, raw)
		case kindidentity.DatabaseBindingControlCompletePath:
			body, status, until = a.completeBindingControl(ctx, raw)
		case kindidentity.DatabasePublicationReadClaimPath:
			body, status, until = a.claimPublicationRead(ctx, raw)
		case kindidentity.DatabasePublicationReadDonePath:
			body, status, until = a.completePublicationRead(ctx, raw)
		default:
			body, status, until = a.publicationRead(ctx, databasePublicationReadKind(r.RequestURI), raw)
		}
		if until.Before(deadline) {
			deadline = until
		}
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	encoded, err := json.Marshal(body)
	now := time.Now()
	if err != nil || len(encoded) > limit || ctx.Err() != nil || !now.Before(deadline) || !a.allowed(r.TLS, r.URL.Path, now) ||
		response.SetWriteDeadline(deadline) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(encoded)))
	_, _ = w.Write(encoded)
}

func (a *databaseEnrollmentAuthority) work(ctx context.Context, raw []byte) (any, int) {
	var request kindidentity.BaoDatabaseControllerWorkRequest
	if !kindidentity.DecodeBaoDatabaseControllerPacket(raw, &request) || !request.Valid() {
		return nil, http.StatusBadRequest
	}
	if request.InstallationID != a.installation {
		return nil, http.StatusForbidden
	}
	after, err := a.cursor.Open(request.Cursor)
	if err != nil {
		return nil, http.StatusBadRequest
	}
	addresses, err := a.directory.ListCandidates(ctx, after, 2)
	if err != nil {
		return nil, http.StatusServiceUnavailable
	}
	reply := kindidentity.BaoDatabaseControllerWorkResponse{Request: request}
	if len(addresses) == 0 {
		return reply, http.StatusOK
	}
	if len(addresses) == 2 {
		reply.Next, err = a.cursor.Seal(addresses[0])
		if err != nil {
			return nil, http.StatusServiceUnavailable
		}
	}
	// Reserve time to return a continuation when a single scope is slow.
	// Intermittent dependencies on that scope cannot block the rest of the
	// installation, and the next sweep can retry its exact read.
	attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	scope := dborderowner.Scope{InstallationID: a.installation, Address: addresses[0]}
	fact, keys, err := a.observe(attempt, scope)
	switch {
	case err == nil:
		reply.Work = &kindidentity.BaoDatabaseControllerWork{Scope: scope, EnrollmentGeneration: fact.EnrollmentGeneration, PublicationKeys: keys}
	case errors.Is(err, dborderowner.ErrNotFound), errors.Is(err, dborderowner.ErrDenied):
	default:
		reply.Deferred = true
	}
	if !reply.Valid(request) {
		return nil, http.StatusServiceUnavailable
	}
	return reply, http.StatusOK
}

func (a *databaseEnrollmentAuthority) confirm(ctx context.Context, raw []byte, started time.Time) (any, int) {
	var request kindidentity.BaoDatabaseEnrollmentConfirmationRequest
	if !kindidentity.DecodeBaoDatabaseControllerPacket(raw, &request) || !request.Valid() {
		return nil, http.StatusBadRequest
	}
	if request.Scope.InstallationID != a.installation {
		return nil, http.StatusForbidden
	}
	fact, _, err := a.observe(ctx, request.Scope)
	if err != nil || fact.EnrollmentGeneration != request.Generation {
		return nil, http.StatusServiceUnavailable
	}
	reply := kindidentity.BaoDatabaseEnrollmentConfirmationResponse{Request: request, Confirmation: fact}
	if !reply.Valid(request, started, time.Now()) {
		return nil, http.StatusServiceUnavailable
	}
	return reply, http.StatusOK
}

func (a *databaseEnrollmentAuthority) observe(ctx context.Context, scope dborderowner.Scope) (
	kindidentity.DatabaseEnrollmentConfirmation, []dborderowner.Key, error,
) {
	var none kindidentity.DatabaseEnrollmentConfirmation
	var pinned *ioriv1.ControllerTarget
	var keys []dborderowner.Key
	fact, err := a.directory.Resolve(ctx, scope, func(ctx context.Context, asked dborderowner.Scope) (time.Time, error) {
		if asked != scope {
			return time.Time{}, dborderowner.ErrDenied
		}
		target, err := a.target(ctx, scope.Address)
		if err != nil {
			return time.Time{}, err
		}
		if ctx.Err() != nil {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		if target == nil {
			return time.Time{}, dborderowner.ErrNotFound
		}
		if pinned == nil {
			orders, err := a.workload.EnrollmentOrders(target, scope, a.controller, a.cluster, a.audience)
			if err != nil {
				return time.Time{}, err
			}
			if len(orders) == 0 {
				return time.Time{}, dborderowner.ErrNotFound
			}
			keys = make([]dborderowner.Key, 0, len(orders))
			for _, order := range orders {
				keys = append(keys, order.Key)
			}
			pinned = proto.CloneOf(target)
		} else if !proto.Equal(target, pinned) {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		return target.GetLiveWorkloadIdentity().GetExpiresAt().AsTime(), nil
	})
	if err != nil {
		return none, nil, err
	}
	if fact.Scope != scope || pinned == nil || ctx.Err() != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	identity := pinned.GetLiveWorkloadIdentity()
	return kindidentity.DatabaseEnrollmentConfirmation{
		Scope: scope, EnrollmentGeneration: fact.OpenBaoGeneration, AssignmentID: a.workload.TargetID,
		AssignmentGeneration: pinned.GetTarget().GetGeneration(), AssignmentRevision: pinned.GetCurrent().GetRevision(),
		WorkloadServiceAccountID: identity.GetServiceAccountId(), WorkloadClientID: identity.GetClientId(),
		WALGeneration: fact.WALGeneration, ObservedAt: fact.ObservedAt, ValidUntil: fact.ValidUntil,
	}, keys, nil
}
