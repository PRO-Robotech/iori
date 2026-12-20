// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type DatabaseEnrollmentDirectoryConfig struct {
	ClientCA   []byte
	ClientSPKI [sha256.Size]byte
}

type scopeEnrollmentReader interface {
	ListCandidates(context.Context, store.Address, int) ([]store.Address, error)
	Resolve(context.Context, dborderowner.Scope, dborderowner.ScopeDirectoryConfirm) (dborderowner.ScopeEnrollmentObservation, error)
}

type databaseEnrollmentAuthority struct {
	installation string
	controller   string
	workload     dborderbridge.InstallationWorkloadTarget
	cluster      string
	audience     string
	directory    scopeEnrollmentReader
	target       func(context.Context, store.Address) (*ioriv1.ControllerTarget, error)
	cursor       *service.DatabaseEnrollmentCursor
	slots        chan struct{}
	clientSPKI   [sha256.Size]byte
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
	native := projection.NativeWorkloads
	directory, err := dborderowner.NewScopeEnrollmentDirectory(c.Vault.InstallationID, pool, wal)
	if err != nil {
		return err
	}
	if err := directory.CheckRuntime(ctx); err != nil {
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
	return authority.mount(server, configuration.ClientCA)
}

// mount extends the TLS listener with a single extra identity. The original
// projection peers still require their original CA, regardless of what CAs
// the handshake advertises for client certificate selection.
func (a *databaseEnrollmentAuthority) mount(server *http.Server, ca []byte) error {
	if server == nil || server.Handler == nil || server.TLSConfig == nil || server.TLSConfig.ClientCAs == nil ||
		server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || server.TLSConfig.MinVersion < tls.VersionTLS13 ||
		server.TLSConfig.GetConfigForClient != nil || len(server.TLSConfig.Certificates) != 1 || a.clientSPKI == ([sha256.Size]byte{}) {
		return errors.New("database enrollment directory requires a private verified TLS listener")
	}
	tlsConfig := server.TLSConfig.Clone()
	serverLeaf := tlsConfig.Certificates[0].Leaf
	if !ownerhttp.MatchesPeerURI(serverLeaf, kindidentity.DatabaseEnrollmentDirectoryServerURI) ||
		sha256.Sum256(serverLeaf.RawSubjectPublicKeyInfo) == a.clientSPKI {
		return errors.New("database enrollment directory requires the installed API certificate and separate client key")
	}
	block, remaining := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(remaining)) != 0 {
		return errors.New("database enrollment directory requires one dedicated client CA")
	}
	anchor, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !anchor.IsCA || !anchor.BasicConstraintsValid || anchor.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("database enrollment directory requires a client CA certificate")
	}
	roots := tlsConfig.ClientCAs.Clone()
	roots.AddCert(anchor)
	if tlsConfig.ClientCAs.Equal(roots) {
		return errors.New("database enrollment directory requires its own client CA")
	}
	tlsConfig.ClientCAs = roots
	projectionVerify := tlsConfig.VerifyConnection
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		platform := enrollmentDirectoryPeer(&state)
		// The TLS handshake has already verified the chains. Attribute the
		// session only to a chain that ends at the correct installed anchor.
		if !slices.ContainsFunc(state.VerifiedChains, func(chain []*x509.Certificate) bool {
			return len(chain) != 0 && chain[len(chain)-1].Equal(anchor) == platform
		}) {
			return dborderowner.ErrDenied
		}
		if platform {
			leaf := state.PeerCertificates[0]
			if sha256.Sum256(leaf.RawSubjectPublicKeyInfo) != a.clientSPKI || len(leaf.ExtKeyUsage) != 1 ||
				leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 {
				return dborderowner.ErrDenied
			}
			return nil
		}
		if projectionVerify != nil {
			return projectionVerify(state)
		}
		return nil
	}
	server.TLSConfig = tlsConfig
	projection := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if enrollmentDirectoryPeer(request.TLS) || request.URL.Path == kindidentity.BaoDatabaseControllerWorkPath ||
			request.URL.Path == kindidentity.BaoDatabaseEnrollmentConfirmationPath {
			a.ServeHTTP(w, request)
			return
		}
		projection.ServeHTTP(w, request)
	})
	return nil
}

func enrollmentDirectoryPeer(state *tls.ConnectionState) bool {
	return state != nil && len(state.PeerCertificates) != 0 &&
		ownerhttp.MatchesPeerURI(state.PeerCertificates[0], kindidentity.DatabaseEnrollmentDirectoryClientURI)
}

func (a *databaseEnrollmentAuthority) allowed(state *tls.ConnectionState, at time.Time) bool {
	return enrollmentDirectoryPeer(state) && ownerhttp.PeerValidAt(*state, at) &&
		sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) == a.clientSPKI
}

func (a *databaseEnrollmentAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	w.Header().Set("Cache-Control", "no-store")
	if !a.allowed(r.TLS, started) || len(r.Header.Values("Authorization")) != 0 ||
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
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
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
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
	if err != nil || len(r.Trailer) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var body any
	var status int
	if r.RequestURI == kindidentity.BaoDatabaseControllerWorkPath {
		body, status = a.work(ctx, raw)
	} else {
		body, status = a.confirm(ctx, raw, started)
		if confirmation, ok := body.(kindidentity.BaoDatabaseEnrollmentConfirmationResponse); ok && confirmation.Confirmation.ValidUntil.Before(deadline) {
			deadline = confirmation.Confirmation.ValidUntil
		}
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	encoded, err := json.Marshal(body)
	now := time.Now()
	if err != nil || len(encoded) > limit || ctx.Err() != nil || !now.Before(deadline) || !a.allowed(r.TLS, now) ||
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
