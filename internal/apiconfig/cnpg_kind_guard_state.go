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

type cnpgGuardStatePeer struct {
	epoch                cnpgKindWriterFenceEpoch
	targetPin, readerPin [sha256.Size]byte
	leaseKey             ed25519.PublicKey
}

func (a *cnpgKindWriterFenceAuthority) guardReaderPin(ctx context.Context) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	token, err := a.credentials(ctx)
	if err != nil {
		return zero, err
	}
	clients, err := a.configMap(ctx, token, cnpgKindGuardPinsRecord)
	if err != nil {
		return zero, err
	}
	readerPin, err := ownerFingerprint(clients.Data[kindQualificationReadCallerPin])
	served, serveErr := ownerFingerprint(clients.Data[kindQualificationTargetServerPin])
	if err != nil || serveErr != nil || clients.Metadata.UID != a.profile.QualificationClientsUID || len(clients.Data) != 5 ||
		readerPin == zero || readerPin == a.servingPin || readerPin == a.kubePin || readerPin == a.signingPin ||
		served != a.servingPin {
		return zero, dborderowner.ErrDenied
	}
	return readerPin, nil
}

func (a *cnpgKindWriterFenceAuthority) guardStatePeer(ctx context.Context) (cnpgGuardStatePeer, error) {
	var zero cnpgGuardStatePeer
	_, targetPin, err := a.open(ctx)
	if err != nil {
		return zero, err
	}
	readerPin, err := a.guardReaderPin(ctx)
	if err != nil || readerPin == targetPin {
		return zero, dborderowner.ErrDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped || ctx.Err() != nil {
		return zero, dborderowner.ErrUnavailable
	}
	return cnpgGuardStatePeer{epoch: a.admitted.Epoch, targetPin: targetPin, readerPin: readerPin, leaseKey: a.leaseKey}, nil
}

func (a cnpgGuardStateAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !cnpgAuditExactPath(r, dbordereffect.CNPGKindWriterGuardStatePath) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	leaf := r.TLS.PeerCertificates[0]
	witness := ownerhttp.MatchesPeerURI(leaf, qualificationCaptureTargetURI)
	if !witness && !ownerhttp.MatchesPeerURI(leaf, cnpgKindReaderURI) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	for _, name := range []string{"Authorization", "Proxy-Authorization", "X-Vault-Token", "Cookie"} {
		if len(r.Header.Values(name)) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), cnpgKindGuardRPCBudget)
	defer cancel()
	stop := context.AfterFunc(a.fence.lifetime, cancel)
	defer stop()
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	peer, err := a.fence.guardStatePeer(ctx)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !peer.allows(r.TLS, witness) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var request cnpgGuardStateRequest
	if !readBoundedCNPGNativeAuditPacket(w, r.WithContext(ctx), &request, cnpgKindGuardStateLimit) {
		return
	}
	reply, err := a.exchange(ctx, peer, witness, request)
	switch {
	case errors.Is(err, dborderowner.ErrInvalid):
		w.WriteHeader(http.StatusBadRequest)
		return
	case errors.Is(err, dborderowner.ErrDenied):
		w.WriteHeader(http.StatusForbidden)
		return
	case errors.Is(err, store.ErrCNPGKindWriterGuardConflict):
		w.WriteHeader(http.StatusConflict)
		return
	case err != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	current, err := a.fence.guardStatePeer(ctx)
	body, encodeErr := json.Marshal(reply)
	if err != nil || current.epoch != peer.epoch || !current.allows(r.TLS, witness) ||
		ctx.Err() != nil || encodeErr != nil || len(body) > cnpgKindGuardStateLimit {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (p cnpgGuardStatePeer) allows(state *tls.ConnectionState, witness bool) bool {
	if witness {
		return databaseOwnerPeerIdentity(qualificationCaptureTargetURI, p.targetPin, state)
	}
	return databaseOwnerPeerIdentity(cnpgKindReaderURI, p.readerPin, state)
}

func (a cnpgGuardStateAuthority) exchange(ctx context.Context, peer cnpgGuardStatePeer, witness bool, q cnpgGuardStateRequest) (cnpgGuardStateResponse, error) {
	if !jwsv1.ValidJTI(q.Nonce) || !q.allowed(witness) {
		return cnpgGuardStateResponse{}, dborderowner.ErrDenied
	}
	epoch := a.fence.profile.AuditEpochUID
	result := cnpgGuardStateResponse{Nonce: q.Nonce}
	now := time.Now().UTC()
	if q.Action == "read" {
		state, err := a.state.ReadCNPGKindWriterGuard(ctx, epoch)
		if err != nil {
			return cnpgGuardStateResponse{}, err
		}
		now = time.Now().UTC()
		result.Requested = state.Requested
		if len(state.Lease) != 0 && (witness || now.Before(state.WitnessUntil)) {
			var signed dbordereffect.CNPGSignedWriterGuardLease
			if !decodeDatabaseOwnerPacket(state.Lease, &signed) || !peer.acceptsLease(signed, state.ExchangeID, now) {
				return cnpgGuardStateResponse{}, dborderowner.ErrDenied
			}
			result.ExchangeID, result.Signed = state.ExchangeID, &signed
			if witness {
				result.WitnessUntil = state.WitnessUntil
			}
			return result, nil
		}
		if now.Before(state.ExchangeUntil) && len(state.Lease) == 0 {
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
		if state.ExchangeID != q.ExchangeID || !decodeDatabaseOwnerPacket(state.Receipts, &receipts) ||
			!cnpgGuardLeaseMatchesReceipts(q.Signed.Lease, receipts) {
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

func newCNPGGuardStateClient(endpoint AssignmentDatabaseQualificationEndpoint, clientURI string) (cnpgGuardStateCall, error) {
	if endpoint.Owner.Origin != cnpgKindWriterFenceOrigin || endpoint.Owner.PeerURI != cnpgKindWriterFenceServer ||
		(clientURI != cnpgKindReaderURI && clientURI != qualificationCaptureTargetURI) {
		return nil, dborderowner.ErrInvalid
	}
	transport, err := endpoint.load(cnpgKindGuardRPCBudget)
	if err != nil || !ownerhttp.MatchesPeerURI(transport.ClientCertificate.Leaf, clientURI) ||
		sha256.Sum256(transport.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) == transport.PeerSPKISHA256 {
		return nil, dborderowner.ErrDenied
	}
	transport.Path = dbordereffect.CNPGKindWriterGuardStatePath
	transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
	transport.RequestLimit, transport.ResponseLimit = cnpgKindGuardStateLimit, cnpgKindGuardStateLimit
	transport.ReadClientCertificate = currentAdmissionClientCertificate(endpoint.Owner.TLS)
	client, err := ownerhttp.New(transport)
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
