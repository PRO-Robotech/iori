//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

// attachDatabaseOrderStatus installs a dedicated read role on the existing
// controller directory listener. This API identity cannot enter any other
// directory route, and other directory identities cannot read this status.
func attachDatabaseOrderStatus(server *http.Server, installation string, peer AssignmentDatabaseStatusPeer,
	metadata NativeDatabaseProviderRuntime, admission *AssignmentDatabaseAdmissionProviderPeer,
	publication *AssignmentDatabasePublicationPeer, read dborderstatus.Reader,
) error {
	pin, err := peer.fingerprint()
	if err != nil || !jwsv1.ValidID(installation) || read == nil || publication == nil {
		return dborderowner.ErrInvalid
	}
	if peer.PeerURI == metadata.PeerURI || pin == metadata.PeerSPKI {
		return dborderowner.ErrDenied
	}
	if admission != nil {
		otherPin, err := admission.fingerprint()
		if err != nil || peer.PeerURI == admission.PeerURI || pin == otherPin {
			return dborderowner.ErrDenied
		}
	}
	otherPin, err := databaseDirectoryPeerFingerprint(publication.PeerURI, publication.PeerSPKISHA256)
	if err != nil || peer.PeerURI == publication.PeerURI || pin == otherPin {
		return dborderowner.ErrDenied
	}
	cfg := server.TLSConfig
	leaf := cfg.Certificates[0].Leaf
	if ownerhttp.MatchesPeerURI(leaf, peer.PeerURI) || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == pin {
		return dborderowner.ErrDenied
	}
	verify := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) != 0 && databaseOwnerPeerIdentity(peer.PeerURI, pin, &state) {
			return nil
		}
		return verify(state)
	}
	status := databaseOrderStatusListener{
		installation: installation, publication: *publication, read: read, slots: make(chan struct{}, 4),
		peer: NativeDatabaseProviderRuntime{PeerURI: peer.PeerURI, PeerSPKI: pin},
	}
	other := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == dborderstatus.OwnerStatusPath || databaseOwnerPeerIdentity(peer.PeerURI, pin, r.TLS) {
			status.serve(w, r)
			return
		}
		other.ServeHTTP(w, r)
	})
	return nil
}

type databaseOrderStatusListener struct {
	installation string
	publication  AssignmentDatabasePublicationPeer
	peer         NativeDatabaseProviderRuntime
	read         dborderstatus.Reader
	slots        chan struct{}
}

func (s databaseOrderStatusListener) serve(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	w.Header().Set("Cache-Control", "no-store")
	if !providerProbePeer(s.peer, r.TLS, started) || r.RequestURI != dborderstatus.OwnerStatusPath ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 ||
		len(r.Header.Values("X-Vault-Token")) != 0 || len(r.Header.Values("Cookie")) != 0 {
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
	if expires := r.TLS.PeerCertificates[0].NotAfter; expires.Before(deadline) {
		deadline = expires
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	response := http.NewResponseController(w)
	if response.SetReadDeadline(deadline) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, dborderstatus.OwnerStatusLimit))
	var request dborderstatus.OwnerStatusRequest
	if err != nil || len(r.Trailer) != 0 || !dborderstatus.DecodeOwnerStatusPacket(raw, &request) || !request.Valid(s.installation) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	scope := dborderowner.Scope{InstallationID: request.Basis.InstallationID, Address: request.Basis.Address}
	if !s.publication.allowsWriter(scope, s.installation) {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if request.IncludeCNPGMetrics {
		ctx = dborderstatus.WithCNPGMetrics(ctx)
	}
	if request.IncludeCNPGLogs {
		ctx = dborderstatus.WithCNPGLogs(ctx)
	}
	observation, err := s.read(ctx, request.Basis)
	now := time.Now().UTC()
	if deadline.Before(observation.FreshUntil) {
		observation.FreshUntil = deadline.UTC()
	}
	for _, field := range []**contract.Ownership{&observation.CNPGMetrics, &observation.CNPGLogs} {
		proof := *field
		if proof == nil {
			continue
		}
		if proof.ObservedAt.Before(started) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if observation.FreshUntil.Before(proof.FreshUntil) {
			narrowed := *proof
			narrowed.FreshUntil = observation.FreshUntil
			*field = &narrowed
		}
	}
	reply := dborderstatus.OwnerStatusReply{Request: request, EvaluatedAt: now, Observation: observation}
	if err != nil || ctx.Err() != nil || !reply.Valid(request) || observation.ObservedAt.Before(started) ||
		!providerProbePeer(s.peer, r.TLS, now) || response.SetWriteDeadline(observation.FreshUntil) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, err := json.Marshal(reply)
	if err != nil || len(body) > dborderstatus.OwnerStatusLimit {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}
