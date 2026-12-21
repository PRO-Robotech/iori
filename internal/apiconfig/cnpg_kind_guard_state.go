// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	cnpgKindGuardRPCBudget  = 3 * time.Second
	cnpgKindGuardPoll       = 250 * time.Millisecond
	cnpgKindGuardLeaseLimit = 5 << 20
	cnpgKindGuardStateLimit = cnpgKindGuardLeaseLimit + (16 << 10)
	cnpgKindGuardPinsRecord = "iori-cnpg-qualification-clients"
)

type cnpgGuardStateRequest struct {
	Nonce      string                                    `json:"nonce"`
	Action     string                                    `json:"action"`
	ExchangeID string                                    `json:"exchangeId,omitempty"`
	Claim      string                                    `json:"claim,omitempty"`
	Challenge  *dbordereffect.CNPGGuardChallenge         `json:"challenge,omitempty"`
	Receipts   []dbordereffect.CNPGGuardReceipt          `json:"receipts,omitempty"`
	Signed     *dbordereffect.CNPGSignedWriterGuardLease `json:"signed,omitempty"`
}

type cnpgGuardStateResponse struct {
	Nonce        string                                    `json:"nonce"`
	Requested    bool                                      `json:"requested,omitempty"`
	ExchangeID   string                                    `json:"exchangeId,omitempty"`
	Claimed      bool                                      `json:"claimed,omitempty"`
	Challenge    *dbordereffect.CNPGGuardChallenge         `json:"challenge,omitempty"`
	Receipts     []dbordereffect.CNPGGuardReceipt          `json:"receipts,omitempty"`
	Signed       *dbordereffect.CNPGSignedWriterGuardLease `json:"signed,omitempty"`
	WitnessUntil time.Time                                 `json:"witnessUntil,omitzero"`
}

type cnpgGuardStateCall func(context.Context, cnpgGuardStateRequest) (cnpgGuardStateResponse, error)

type cnpgGuardStateRepository interface {
	ReadCNPGKindWriterGuard(context.Context, string) (store.CNPGKindWriterGuardState, error)
	AdvanceCNPGKindWriterGuard(context.Context, string, string, string, string, time.Time, []byte) error
}

type cnpgGuardStateAuthority struct {
	fence *cnpgKindWriterFenceAuthority
	state cnpgGuardStateRepository
	slots chan struct{}
}

type cnpgProjectionClientPins struct {
	reader, verifier [sha256.Size]byte
}

type cnpgGuardStatePeer struct {
	epoch                          cnpgKindWriterFenceEpoch
	targetPin                      [sha256.Size]byte
	clients                        cnpgProjectionClientPins
	leaseKey, auditKey, captureKey ed25519.PublicKey
}

func (a *cnpgKindWriterFenceAuthority) guardReaderPin(ctx context.Context) ([sha256.Size]byte, error) {
	pins, err := a.qualificationClientPins(ctx)
	return pins.reader, err
}

func (a *cnpgKindWriterFenceAuthority) qualificationVerifierPin(ctx context.Context) ([sha256.Size]byte, error) {
	pins, err := a.qualificationClientPins(ctx)
	return pins.verifier, err
}

func (a *cnpgFenceController) qualificationClientPins(ctx context.Context) (cnpgProjectionClientPins, error) {
	var zero cnpgProjectionClientPins
	token, err := a.credentials(ctx)
	if err != nil {
		return zero, err
	}
	clients, err := a.configMap(ctx, token, cnpgKindGuardPinsRecord)
	if err != nil {
		return zero, err
	}
	reader, readerErr := ownerFingerprint(clients.Data[kindQualificationReadCallerPin])
	verifier, verifierErr := ownerFingerprint(clients.Data[kindQualificationIssuerCallerPin])
	served, servedErr := ownerFingerprint(clients.Data[kindQualificationTargetServerPin])
	if readerErr != nil || verifierErr != nil || servedErr != nil || clients.Metadata.UID != a.profile.QualificationClientsUID ||
		len(clients.Data) != 5 || served != a.servingPin || reader == verifier {
		return zero, dborderowner.ErrDenied
	}
	for _, pin := range [][sha256.Size]byte{reader, verifier} {
		if pin == ([sha256.Size]byte{}) || pin == a.servingPin || pin == a.kubePin || pin == a.signingPin {
			return zero, dborderowner.ErrDenied
		}
	}
	return cnpgProjectionClientPins{reader: reader, verifier: verifier}, nil
}

func (a *cnpgFenceController) guardStatePeer(ctx context.Context) (cnpgGuardStatePeer, error) {
	var zero cnpgGuardStatePeer
	_, targetPin, err := a.open(ctx)
	if err != nil {
		return zero, err
	}
	clients, err := a.qualificationClientPins(ctx)
	if err != nil || clients.reader == targetPin || clients.verifier == targetPin {
		return zero, dborderowner.ErrDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped || ctx.Err() != nil {
		return zero, dborderowner.ErrUnavailable
	}
	return cnpgGuardStatePeer{epoch: a.admitted.Epoch, targetPin: targetPin, clients: clients, leaseKey: a.leaseKey, auditKey: a.auditKey, captureKey: a.captureKey}, nil
}

type cnpgKindProjectionRequest struct {
	ctx       context.Context
	peer      cnpgGuardStatePeer
	witness   bool
	callerURI string
	release   func()
}

func (a *cnpgKindWriterFenceAuthority) beginStateRequest(w http.ResponseWriter, r *http.Request, path, callerURI string,
	slots chan struct{},
) *cnpgKindProjectionRequest {
	w.Header().Set("Cache-Control", "no-store")
	if !cnpgAuditExactPath(r, path) {
		w.WriteHeader(http.StatusNotFound)
		return nil
	}
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return nil
	}
	leaf := r.TLS.PeerCertificates[0]
	witness := ownerhttp.MatchesPeerURI(leaf, qualificationCaptureTargetURI)
	if !witness && !ownerhttp.MatchesPeerURI(leaf, callerURI) {
		w.WriteHeader(http.StatusForbidden)
		return nil
	}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "X-Vault-Token", "Cookie"} {
		if len(r.Header.Values(name)) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return nil
		}
	}
	select {
	case slots <- struct{}{}:
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), cnpgKindGuardRPCBudget)
	stop := context.AfterFunc(a.lifetime, cancel)
	release := func() {
		stop()
		cancel()
		<-slots
	}
	peer, err := a.guardStatePeer(ctx)
	if err != nil || a.lifetime.Err() != nil {
		release()
		w.WriteHeader(http.StatusServiceUnavailable)
		return nil
	}
	if !peer.allows(r.TLS, witness, callerURI) {
		release()
		w.WriteHeader(http.StatusForbidden)
		return nil
	}
	return &cnpgKindProjectionRequest{ctx: ctx, peer: peer, witness: witness, callerURI: callerURI, release: release}
}

func (a *cnpgKindWriterFenceAuthority) writeStateResponse(w http.ResponseWriter, state *tls.ConnectionState,
	auth *cnpgKindProjectionRequest, result any, limit int, until time.Time,
) {
	current, err := a.guardStatePeer(auth.ctx)
	body, encodeErr := json.Marshal(result)
	if err != nil || current.epoch != auth.peer.epoch || !ownerhttp.PeerValidAt(*state, time.Now()) ||
		!current.allows(state, auth.witness, auth.callerURI) || auth.ctx.Err() != nil || a.lifetime.Err() != nil ||
		encodeErr != nil || len(body) > limit || !until.IsZero() && !time.Now().Before(until) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func cnpgProjectionStateError(err, conflict error) int {
	switch {
	case errors.Is(err, dborderowner.ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, dborderowner.ErrDenied):
		return http.StatusForbidden
	case errors.Is(err, conflict):
		return http.StatusConflict
	default:
		return http.StatusServiceUnavailable
	}
}

func (a cnpgGuardStateAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := a.fence.beginStateRequest(w, r, dbordereffect.CNPGKindWriterGuardStatePath, cnpgKindReaderURI, a.slots)
	if auth == nil {
		return
	}
	defer auth.release()
	var request cnpgGuardStateRequest
	if !readBoundedCNPGNativeAuditPacket(w, r.WithContext(auth.ctx), &request, cnpgKindGuardStateLimit) {
		return
	}
	reply, err := a.exchange(auth.ctx, auth.peer, auth.witness, request)
	if err != nil {
		w.WriteHeader(cnpgProjectionStateError(err, store.ErrCNPGKindWriterGuardConflict))
		return
	}
	var deadline time.Time
	if reply.Signed != nil {
		deadline = reply.Signed.Lease.ValidUntil.Add(-2 * time.Second)
		if !auth.witness && reply.WitnessUntil.Before(deadline) {
			deadline = reply.WitnessUntil
		}
	}
	a.fence.writeStateResponse(w, r.TLS, auth, reply, cnpgKindGuardStateLimit, deadline)
}

func (p cnpgGuardStatePeer) allows(state *tls.ConnectionState, witness bool, callerURI string) bool {
	if witness {
		return databaseOwnerPeerIdentity(qualificationCaptureTargetURI, p.targetPin, state)
	}
	switch callerURI {
	case cnpgKindReaderURI:
		return databaseOwnerPeerIdentity(callerURI, p.clients.reader, state)
	case cnpgKindCaptureCaller:
		return databaseOwnerPeerIdentity(callerURI, p.clients.verifier, state)
	default:
		return false
	}
}

func (a cnpgGuardStateAuthority) exchange(ctx context.Context, peer cnpgGuardStatePeer, witness bool, q cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
	if !jwsv1.ValidJTI(q.Nonce) || !q.allowed(witness) {
		return cnpgGuardStateResponse{}, dborderowner.ErrDenied
	}
	epoch := a.fence.profile.AuditEpochUID
	result := cnpgGuardStateResponse{Nonce: q.Nonce}
	now := time.Now().UTC()
	if q.Action == "read" || q.Action == "renewal" {
		state, err := a.state.ReadCNPGKindWriterGuard(ctx, epoch)
		if err != nil {
			return cnpgGuardStateResponse{}, err
		}
		now = time.Now().UTC()
		pending := state.ExchangeID != state.LeaseExchangeID && now.Before(state.ExchangeUntil)
		// Demand can expire after opening. A pending exchange retains its
		// original deadline even when the requester has already stopped.
		result.Requested = state.Requested || pending
		// A normal read always prefers the current lease. A renewer that already
		// knows its nonce can observe the next exchange without displacing it.
		// After promotion, even a late renewal read sees the replacement.
		skipCurrent := q.Action == "renewal" && q.ExchangeID == state.LeaseExchangeID
		if !skipCurrent && len(state.Lease) != 0 && (witness || now.Before(state.WitnessUntil)) {
			var signed dbordereffect.CNPGSignedWriterGuardLease
			if !decodeDatabaseOwnerPacket(state.Lease, &signed) || !peer.acceptsLease(signed, state.LeaseExchangeID, now) {
				return cnpgGuardStateResponse{}, dborderowner.ErrDenied
			}
			result.ExchangeID, result.Signed, result.WitnessUntil = state.LeaseExchangeID, &signed, state.WitnessUntil
			return result, nil
		}
		if pending {
			var challenge dbordereffect.CNPGGuardChallenge
			if !decodeDatabaseOwnerPacket(state.Challenge, &challenge) || !validCNPGGuardChallenge(&challenge, state.ExchangeID, now) ||
				!challenge.ExpiresAt.Equal(state.ExchangeUntil) {
				return cnpgGuardStateResponse{}, dborderowner.ErrDenied
			}
			result.ExchangeID, result.Claimed, result.Challenge = state.ExchangeID, state.Claimed, &challenge
			if witness && len(state.Receipts) != 0 && !decodeDatabaseOwnerPacket(state.Receipts, &result.Receipts) {
				return cnpgGuardStateResponse{}, dborderowner.ErrDenied
			}
		}
		return result, nil
	}
	var body []byte
	var err error
	var deadline time.Time
	switch q.Action {
	case "open":
		if !validCNPGGuardChallenge(q.Challenge, q.ExchangeID, now) {
			return cnpgGuardStateResponse{}, dborderowner.ErrInvalid
		}
		deadline = q.Challenge.ExpiresAt
		body, err = json.Marshal(q.Challenge)
	case "receipts":
		if !validCNPGGuardReceipts(q.Receipts, q.ExchangeID, now) {
			return cnpgGuardStateResponse{}, dborderowner.ErrInvalid
		}
		state, readErr := a.state.ReadCNPGKindWriterGuard(ctx, epoch)
		if readErr != nil {
			return cnpgGuardStateResponse{}, readErr
		}
		var challenge dbordereffect.CNPGGuardChallenge
		if state.ExchangeID != q.ExchangeID || !decodeDatabaseOwnerPacket(state.Challenge, &challenge) ||
			!validCNPGGuardChallenge(&challenge, q.ExchangeID, time.Now()) {
			return cnpgGuardStateResponse{}, store.ErrCNPGKindWriterGuardConflict
		}
		for i, receipt := range q.Receipts {
			if receipt.Nonce != challenge.Nonces[i] {
				return cnpgGuardStateResponse{}, dborderowner.ErrDenied
			}
		}
		body, err = json.Marshal(q.Receipts)
	case "lease":
		if !peer.acceptsLease(*q.Signed, q.ExchangeID, now) {
			return cnpgGuardStateResponse{}, dborderowner.ErrDenied
		}
		state, readErr := a.state.ReadCNPGKindWriterGuard(ctx, epoch)
		if readErr != nil {
			return cnpgGuardStateResponse{}, readErr
		}
		var receipts []dbordereffect.CNPGGuardReceipt
		// An exact retry after promotion is matched by the SQL CAS against the
		// stored bytes and deadline. Receipts may already belong to a successor.
		if state.LeaseExchangeID != q.ExchangeID && (state.ExchangeID != q.ExchangeID ||
			!decodeDatabaseOwnerPacket(state.Receipts, &receipts) || !cnpgGuardLeaseMatchesReceipts(q.Signed.Lease, receipts)) {
			return cnpgGuardStateResponse{}, store.ErrCNPGKindWriterGuardConflict
		}
		deadline = q.Signed.Lease.ValidUntil
		body, err = json.Marshal(q.Signed)
	}
	if err != nil || ctx.Err() != nil || len(body) > cnpgKindGuardLeaseLimit {
		return cnpgGuardStateResponse{}, dborderowner.ErrUnavailable
	}
	return result, a.state.AdvanceCNPGKindWriterGuard(ctx, epoch, q.Action, q.ExchangeID, q.Claim, deadline, body)
}

func (q cnpgGuardStateRequest) allowed(witness bool) bool {
	dataAbsent := q.Challenge == nil && len(q.Receipts) == 0 && q.Signed == nil
	validExchange := jwsv1.ValidJTI(q.ExchangeID) && q.ExchangeID != q.Nonce
	switch q.Action {
	case "renewal":
		return validExchange && dataAbsent && q.Claim == ""
	case "read", "request":
		return (q.Action == "read" || !witness) && dataAbsent && q.ExchangeID == "" && q.Claim == ""
	case "open":
		return witness && validExchange && q.Claim == "" && q.Challenge != nil && len(q.Receipts) == 0 && q.Signed == nil
	case "claim":
		return !witness && validExchange && dataAbsent && jwsv1.ValidJTI(q.Claim) && q.Claim != q.ExchangeID
	case "receipts":
		return !witness && validExchange && jwsv1.ValidJTI(q.Claim) && q.Claim != q.ExchangeID &&
			q.Challenge == nil && len(q.Receipts) == 3 && q.Signed == nil
	case "lease":
		return witness && validExchange && q.Claim == "" && q.Challenge == nil && len(q.Receipts) == 0 && q.Signed != nil
	case "witness":
		return witness && validExchange && q.Claim == "" && dataAbsent
	default:
		return false
	}
}

func validCNPGGuardChallenge(c *dbordereffect.CNPGGuardChallenge, id string, now time.Time) bool {
	return c != nil && len(c.Nonces) == 3 && c.Nonces[0] == id && jwsv1.ValidJTI(id) &&
		jwsv1.ValidJTI(c.Nonces[1]) && jwsv1.ValidJTI(c.Nonces[2]) &&
		c.Nonces[1] != id && c.Nonces[2] != id && c.Nonces[1] != c.Nonces[2] &&
		now.Before(c.ExpiresAt) && !c.ExpiresAt.After(now.Add(30*time.Second))
}

func validCNPGGuardReceipts(r []dbordereffect.CNPGGuardReceipt, id string, now time.Time) bool {
	if len(r) != 3 || r[0].Nonce != id {
		return false
	}
	last := now.Add(-30 * time.Second)
	seen := map[string]bool{}
	for _, proof := range r {
		if !jwsv1.ValidJTI(proof.Nonce) || !jwsv1.ValidJTI(proof.AuditID) || proof.Nonce == proof.AuditID ||
			seen[proof.Nonce] || seen[proof.AuditID] || proof.HTTPStatus != http.StatusForbidden ||
			proof.StartedAt.Before(last) || proof.FinishedAt.Before(proof.StartedAt) ||
			proof.FinishedAt.After(now.Add(time.Second)) || len(proof.Response) > 240<<10 ||
			!bytes.HasPrefix(proof.Response, []byte("{")) || !json.Valid(proof.Response) {
			return false
		}
		seen[proof.Nonce], seen[proof.AuditID] = true, true
		last = proof.FinishedAt
	}
	return true
}

func cnpgGuardLeaseMatchesReceipts(lease dbordereffect.CNPGWriterGuardLease, receipts []dbordereffect.CNPGGuardReceipt) bool {
	if len(receipts) != len(lease.Probes) {
		return false
	}
	for i, probe := range lease.Probes {
		receipt := receipts[i]
		if probe.Nonce != receipt.Nonce || probe.AuditID != receipt.AuditID || probe.HTTPStatus != receipt.HTTPStatus ||
			!probe.StartedAt.Equal(receipt.StartedAt) || !probe.FinishedAt.Equal(receipt.FinishedAt) ||
			!bytes.Equal(probe.Response, receipt.Response) {
			return false
		}
	}
	return true
}

func (p cnpgGuardStatePeer) acceptsLease(signed dbordereffect.CNPGSignedWriterGuardLease, id string, now time.Time) bool {
	lease := signed.Lease
	if len(p.leaseKey) != ed25519.PublicKeySize || lease.Mechanism != dbordereffect.CNPGWriterGuardOperationalFence || lease.Revision.Name != "iori-controller-cnpg-create" ||
		lease.Probes[0].Nonce != id || !jwsv1.ValidJTI(id) || !jwsv1.ValidJTI(lease.Writer.UID) ||
		lease.Writer.Username != "system:serviceaccount:prt-iori:iori-controller" || lease.WebhookName != p.epoch.CreateWebhookName ||
		lease.Namespace != (dbordereffect.NamespaceTarget{ClusterID: p.epoch.Namespace.ClusterID, Namespace: p.epoch.Namespace.Name,
			NamespaceUID: p.epoch.Namespace.UID, Scope: dborderowner.Scope{InstallationID: p.epoch.Namespace.InstallationID}}) ||
		lease.APIServer != (dbordereffect.CNPGWriterGuardAPIServer{Origin: p.epoch.APIServer.Origin, UID: p.epoch.APIServer.UID,
			SPKISHA256: cnpgAuditSHA256(p.epoch.APIServer.SPKISHA256)}) ||
		lease.IssuedAt.After(now.Add(time.Second)) || !now.Add(2*time.Second).Before(lease.ValidUntil) ||
		lease.ValidUntil.After(now.Add(2*time.Minute)) || len(signed.Signature) != ed25519.SignatureSize {
		return false
	}
	wire, err := dbordereffect.CNPGWriterGuardLeaseProofBody(lease)
	return err == nil && ed25519.Verify(p.leaseKey, wire, signed.Signature)
}

func newCNPGKindProjectionClient(endpoint AssignmentDatabaseQualificationEndpoint, clientURI, path string,
	requestLimit, responseLimit int,
) (*ownerhttp.Client, error) {
	if endpoint.Owner.Origin != cnpgKindWriterFenceOrigin || endpoint.Owner.PeerURI != cnpgKindWriterFenceServer ||
		(clientURI != cnpgKindReaderURI && clientURI != qualificationCaptureTargetURI && clientURI != cnpgKindCaptureCaller) {
		return nil, dborderowner.ErrInvalid
	}
	transport, err := endpoint.load(cnpgKindGuardRPCBudget)
	if err != nil || !ownerhttp.MatchesPeerURI(transport.ClientCertificate.Leaf, clientURI) ||
		sha256.Sum256(transport.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) == transport.PeerSPKISHA256 {
		return nil, dborderowner.ErrDenied
	}
	transport.Path = path
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	transport.RequestLimit, transport.ResponseLimit = requestLimit, responseLimit
	transport.ReadClientCertificate = currentAdmissionClientCertificate(endpoint.Owner.TLS)
	return ownerhttp.New(transport)
}

func newCNPGGuardStateClient(endpoint AssignmentDatabaseQualificationEndpoint, clientURI string) (cnpgGuardStateCall, error) {
	client, err := newCNPGKindProjectionClient(endpoint, clientURI, dbordereffect.CNPGKindWriterGuardStatePath, cnpgKindGuardStateLimit, cnpgKindGuardStateLimit)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, q cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
		id, err := uuid.NewRandom()
		if err != nil {
			return cnpgGuardStateResponse{}, dborderowner.ErrUnavailable
		}
		q.Nonce = id.String()
		body, err := json.Marshal(q)
		if err != nil || !q.allowed(clientURI == qualificationCaptureTargetURI) {
			return cnpgGuardStateResponse{}, dborderowner.ErrInvalid
		}
		raw, status, err := client.PostStatus(ctx, body)
		if status == http.StatusConflict {
			return cnpgGuardStateResponse{}, store.ErrCNPGKindWriterGuardConflict
		}
		var reply cnpgGuardStateResponse
		if err != nil || status != http.StatusOK || !decodeDatabaseOwnerPacket(raw, &reply) || reply.Nonce != q.Nonce {
			return cnpgGuardStateResponse{}, dborderowner.ErrUnavailable
		}
		return reply, nil
	}, nil
}

func sameCNPGGuardChallenge(left, right *dbordereffect.CNPGGuardChallenge) bool {
	return left != nil && right != nil && left.ExpiresAt.Equal(right.ExpiresAt) && slices.Equal(left.Nonces, right.Nonces)
}
