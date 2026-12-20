//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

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

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

type databasePublicationDirectory struct {
	scope               dborderowner.Scope
	useActiveAssignment bool
	peer                NativeDatabaseProviderRuntime
	writers             *activeDatabaseWriterSessions
	slots               chan struct{}
}

func newDatabasePublicationDirectory(installation string, p AssignmentDatabasePublicationPeer, metadata NativeDatabaseProviderRuntime,
	admission *AssignmentDatabaseAdmissionProviderPeer, writers *activeDatabaseWriterSessions,
) (databasePublicationDirectory, error) {
	scope := p.scope(installation)
	pin, err := databaseDirectoryPeerFingerprint(p.PeerURI, p.PeerSPKISHA256)
	validScope := dborderbridge.ValidNativePublicationScope(scope)
	if p.UseActiveAssignment {
		validScope = jwsv1.ValidID(installation) && p.Address == (fenceproof.Address{})
	}
	if err != nil || !validScope || writers == nil || writers.installationID != installation {
		return databasePublicationDirectory{}, dborderowner.ErrInvalid
	}
	if p.PeerURI == metadata.PeerURI || pin == metadata.PeerSPKI {
		return databasePublicationDirectory{}, dborderowner.ErrDenied
	}
	if admission != nil {
		admissionPin, err := admission.fingerprint()
		if err != nil || p.PeerURI == admission.PeerURI || pin == admissionPin {
			return databasePublicationDirectory{}, dborderowner.ErrDenied
		}
	}
	return databasePublicationDirectory{scope: scope, useActiveAssignment: p.UseActiveAssignment, peer: NativeDatabaseProviderRuntime{PeerURI: p.PeerURI, PeerSPKI: pin},
		writers: writers, slots: make(chan struct{}, databaseMetadataConcurrentScopes)}, nil
}

func (d databasePublicationDirectory) allowsScope(scope dborderowner.Scope) bool {
	return dborderbridge.ValidNativePublicationScope(scope) && scope.InstallationID == d.scope.InstallationID &&
		(d.useActiveAssignment || scope == d.scope)
}

func (d databasePublicationDirectory) attach(server *http.Server) error {
	cfg := server.TLSConfig
	leaf := cfg.Certificates[0].Leaf
	if ownerhttp.MatchesPeerURI(leaf, d.peer.PeerURI) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == d.peer.PeerSPKI {
		return dborderowner.ErrDenied
	}
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) != 0 && databaseOwnerPeerIdentity(d.peer.PeerURI, d.peer.PeerSPKI, &state) {
			return nil
		}
		return verify(state)
	}
	other := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == dborderbridge.NativePublicationConfirmationPath || r.RequestURI == kindidentity.BaoDatabasePublicationActivationPath ||
			r.RequestURI == kindidentity.BaoDatabaseControllerWorkPath || r.RequestURI == kindidentity.BaoDatabaseEnrollmentConfirmationPath ||
			r.RequestURI == kindidentity.BaoDatabaseEnrollmentReportPath || r.RequestURI == kindidentity.BaoDatabaseInitialBindingPath ||
			databaseOwnerPeerIdentity(d.peer.PeerURI, d.peer.PeerSPKI, r.TLS) {
			d.serve(w, r)
			return
		}
		other.ServeHTTP(w, r)
	})
	return nil
}

func (d databasePublicationDirectory) serve(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	w.Header().Set("Cache-Control", "no-store")
	if !providerProbePeer(d.peer, r.TLS, started) ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values("X-Vault-Token")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	limit := int64(dborderbridge.NativePublicationConfirmationLimit)
	switch r.RequestURI {
	case dborderbridge.NativePublicationConfirmationPath:
	case kindidentity.BaoDatabaseInitialBindingPath:
		limit = kindidentity.BaoDatabaseInitialBindingLimit
	case kindidentity.BaoDatabaseControllerWorkPath:
		limit = kindidentity.BaoDatabaseControllerWorkLimit
	case kindidentity.BaoDatabaseEnrollmentConfirmationPath:
		limit = kindidentity.BaoDatabaseEnrollmentConfirmationLimit
	case kindidentity.BaoDatabaseEnrollmentReportPath:
		limit = kindidentity.BaoDatabaseEnrollmentReportLimit
	case kindidentity.BaoDatabasePublicationActivationPath:
		if d.writers.activation == nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		limit = kindidentity.BaoDatabasePublicationActivationLimit
	default:
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Type")) != 1 ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	deadline := started.Add(dborderowner.DatabaseProviderProbeLifetime)
	if expiry := r.TLS.PeerCertificates[0].NotAfter; expiry.Before(deadline) {
		deadline = expiry
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	response := http.NewResponseController(w)
	if err := response.SetReadDeadline(deadline); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil || len(r.Trailer) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	select {
	case d.slots <- struct{}{}:
		defer func() { <-d.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if r.RequestURI == kindidentity.BaoDatabaseControllerWorkPath || r.RequestURI == kindidentity.BaoDatabaseEnrollmentConfirmationPath ||
		r.RequestURI == kindidentity.BaoDatabaseEnrollmentReportPath {
		d.serveEnrollment(ctx, w, r, raw, started)
		return
	}
	if r.RequestURI == kindidentity.BaoDatabaseInitialBindingPath {
		d.serveInitialBinding(ctx, w, r, raw, started)
		return
	}
	if r.RequestURI == kindidentity.BaoDatabasePublicationActivationPath {
		d.serveActivation(ctx, w, r, raw)
		return
	}
	var request dborderbridge.NativePublicationConfirmationRequest
	if !dborderbridge.DecodeNativePublicationPacket(raw, &request) || !request.Valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !d.allowsScope(request.Key.Scope) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	committed := false
	err = d.writers.readPublication(ctx, request.Key, func(read context.Context, id string, fact dborderbridge.NativePublicationObservation) error {
		fact.Publication.PublishedAt = fact.Publication.PublishedAt.UTC()
		reply := dborderbridge.NativePublicationConfirmationResponse{Request: request, WriterSessionID: id, Observation: fact}
		body, err := json.Marshal(reply)
		now := time.Now()
		if err != nil || len(body) > dborderbridge.NativePublicationConfirmationLimit || read.Err() != nil ||
			!reply.Valid(request, started, now) || !providerProbePeer(d.peer, r.TLS, now) {
			return dborderowner.ErrUnavailable
		}
		if err := response.SetWriteDeadline(fact.ValidUntil); err != nil {
			return dborderowner.ErrUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		committed = true
		if _, err := w.Write(body); err != nil {
			return err
		}
		return response.Flush()
	})
	if err != nil && !committed {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (d databasePublicationDirectory) serveActivation(ctx context.Context, w http.ResponseWriter, r *http.Request, raw []byte) {
	var request kindidentity.BaoDatabasePublicationActivationRequest
	if !kindidentity.DecodeBaoDatabasePublicationActivationPacket(raw, &request) || request.Version != 1 ||
		!jwsv1.ValidJTI(request.Nonce) || !databaseidentity.ValidRequestID(request.Receipt.Key.RequestID) ||
		!workloaddelivery.ValidMaterialDigest(request.Receipt.SourceDigest) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	receipt := request.Receipt
	scope := receipt.Key.Scope
	if !d.allowsScope(scope) || receipt.Assignment.Scope != scope || receipt.Data.Pin.Scope != scope ||
		receipt.Metadata.Enrollment.Enrollment.Read.Scope != scope {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	reply, err := json.Marshal(kindidentity.BaoDatabasePublicationActivationResponse{
		Version: request.Version, Nonce: request.Nonce, Key: receipt.Key, SourceDigest: receipt.SourceDigest,
		WriterSessionID: receipt.Assignment.WriterSessionID,
	})
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	response := http.NewResponseController(w)
	committed := false
	err = d.writers.activatePublication(ctx, receipt, func(live context.Context) error {
		deadline, _ := live.Deadline()
		now := time.Now()
		if !now.Before(deadline) || !providerProbePeer(d.peer, r.TLS, now) || response.SetWriteDeadline(deadline) != nil {
			return dborderowner.ErrUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(reply)))
		committed = true
		if _, err := w.Write(reply); err != nil {
			return err
		}
		return response.Flush()
	})
	if err == nil || committed {
		return
	}
	switch {
	case errors.Is(err, dborderowner.ErrInvalid):
		w.WriteHeader(http.StatusBadRequest)
	case errors.Is(err, dborderowner.ErrDenied):
		w.WriteHeader(http.StatusForbidden)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}
